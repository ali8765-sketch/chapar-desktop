// The window's behaviour: screens, the connection states and calls to Go (internal/ui).
// License: GPL-3.0-or-later.
(function () {
  'use strict';

  var $ = function (id) { return document.getElementById(id); };
  var SCREENS = ['welcome', 'nickname', 'main', 'settings', 'message'];
  var CONN = ['connected', 'checking', 'no_internet'];
  var STATUS_KEY = {
    disconnected: 'status_disconnected',
    connecting: 'status_connecting',
    connected: 'status_connected',
    checking: 'status_checking',
    no_internet: 'status_no_internet',
    disconnecting: 'status_disconnecting',
    failed: 'status_failed',
    helper_missing: 'status_disconnected'
  };
  var HINT_KEY = {
    disconnected: 'hint_connect',
    failed: 'hint_connect',
    connecting: 'hint_wait',
    disconnecting: 'hint_wait',
    connected: 'hint_disconnect',
    checking: 'hint_disconnect',
    no_internet: 'hint_disconnect',
    helper_missing: ''
  };

  var prefs = { mode: 'iran', rules: false, version: '' };
  var state = { signedIn: false, nickname: '', connected: false, mode: '', killSwitch: false, helper: true };
  var mode = 'iran';
  var phase = 'disconnected';
  var screen = '';
  var seq = 0;
  var signingIn = false;
  var blockedBusy = false;
  var settingsBusy = false;
  var pollBusy = false;
  var newVersion = '';
  var mainErr = null;
  var errs = { welcome: null, nick: null, settings: null, dialog: null, rules: null, message: null };
  var rulesBusy = false;
  var sending = false;
  var sent = false;

  /* ---------- helpers ---------- */

  function api(name) {
    var args = Array.prototype.slice.call(arguments, 1);
    try {
      return Promise.resolve(window.go.ui.App[name].apply(null, args));
    } catch (e) {
      return Promise.reject(e);
    }
  }

  function call(name) {
    return api.apply(null, arguments).then(
      function (r) { return r == null ? '' : String(r); },
      function () { return 'unknown'; }
    );
  }

  function hasText(key) {
    return Object.prototype.hasOwnProperty.call(window.TEXTS, key);
  }

  function t(key, params) {
    var s = hasText(key) ? window.TEXTS[key] : key;
    return s.replace(/\{(\w+)\}/g, function (m, k) {
      return params && Object.prototype.hasOwnProperty.call(params, k) ? params[k] : m;
    });
  }

  function errMsg(e) {
    if (!e) return '';
    return t(hasText('error_' + e.code) ? 'error_' + e.code : e.fb);
  }

  function setErr(id, e) {
    var el = $(id);
    var m = errMsg(e);
    el.textContent = m;
    el.hidden = !m;
  }

  function isBusy() {
    return phase === 'connecting' || phase === 'disconnecting' || phase === 'checking' ||
      signingIn || blockedBusy;
  }

  function derive() {
    if (state.connected) return 'connected';
    if (state.helper === false) return 'helper_missing';
    return 'disconnected';
  }

  function refresh() {
    return api('State').then(function (s) {
      if (s && typeof s === 'object') state = Object.assign({}, state, s);
    }, function () {});
  }

  function savePrefs() {
    api('SavePrefs', mode).catch(function () {});
  }

  /* ---------- texts ---------- */

  function applyTexts() {
    var i, list = document.querySelectorAll('[data-t]');
    for (i = 0; i < list.length; i++) list[i].textContent = t(list[i].getAttribute('data-t'));
    list = document.querySelectorAll('[data-t-label]');
    for (i = 0; i < list.length; i++) list[i].setAttribute('aria-label', t(list[i].getAttribute('data-t-label')));
  }

  /* ---------- rendering ---------- */

  function renderBanners() {
    var upd = $('banner-update');
    upd.hidden = !newVersion;
    if (newVersion) {
      $('banner-update-text').textContent = t('update_available', { name: newVersion, version: newVersion });
    }
    var blocked = !!state.killSwitch && (!state.connected || !state.signedIn) && !isBusy();
    $('banner-blocked').hidden = !blocked;
  }

  function renderWelcome() {
    $('btn-signin').hidden = signingIn;
    $('wait-box').hidden = !signingIn;
    setErr('welcome-error', errs.welcome);
  }

  function renderNickname() {
    setErr('nick-error', errs.nick);
  }

  function renderMain() {
    var sc = $('screen-main');
    sc.setAttribute('data-phase', phase);
    $('status').textContent = t(STATUS_KEY[phase]);
    var hk = HINT_KEY[phase];
    var hint = hk ? t(hk) : '';
    $('hint').textContent = hint;

    var btn = $('btn-connect');
    btn.disabled = phase === 'connecting' || phase === 'disconnecting' || phase === 'helper_missing';
    btn.setAttribute('aria-label', hint || t(STATUS_KEY[phase]));

    var txt = '';
    var retry = false;
    if (phase === 'failed') txt = errMsg(mainErr);
    else if (phase === 'no_internet') { txt = t('no_internet_hint'); retry = true; }
    else if (phase === 'helper_missing') txt = t('helper_missing');
    else if (phase === 'connected' || phase === 'checking') txt = mainErr ? errMsg(mainErr) : t(state.killSwitch ? 'connected_note' : 'not_protected');
    else txt = errMsg(mainErr);
    $('help-text').textContent = txt;
    $('help-text').hidden = !txt;
    $('btn-retry').hidden = !retry;

    var lock = phase === 'connecting' || phase === 'disconnecting';
    $('mode-iran').checked = mode === 'iran';
    $('mode-tor').checked = mode === 'tor';
    $('mode-iran').disabled = lock;
    $('mode-tor').disabled = lock;
    $('mode-note').textContent = t(mode === 'tor' ? 'mode_tor_note' : 'mode_iran_note');
  }

  function renderSettings() {
    $('signed-in').textContent = t('signed_in_as', { name: state.nickname });
    $('about-version').textContent = t('about_version', { name: prefs.version, version: prefs.version });
    $('btn-signout').disabled = settingsBusy;
    $('btn-delete').disabled = settingsBusy;
    $('dlg-confirm').disabled = settingsBusy;
    $('dlg-cancel').disabled = settingsBusy;
    setErr('settings-error', errs.settings);
    setErr('dlg-error', errs.dialog);
  }

  // Runs with every poll: it must never touch what the user is typing.
  function renderMessage() {
    var text = $('message-text');
    text.readOnly = sending;
    $('message-count').textContent = text.value.length + ' / ' + text.maxLength;
    $('btn-message-send').disabled = sending || !text.value.trim();
    var status = sending ? t('message_sending') : (sent ? t('message_sent') : '');
    if ($('message-status').textContent !== status) $('message-status').textContent = status;
    setErr('message-error', errs.message);
  }

  function renderRules() {
    $('rules-ok').disabled = rulesBusy;
    setErr('rules-error', errs.rules);
  }

  function renderAll() {
    renderBanners();
    renderWelcome();
    renderNickname();
    renderMain();
    renderSettings();
    renderMessage();
    renderRules();
  }

  function go(name) {
    screen = name;
    closeDialog('dlg-rules');
    for (var i = 0; i < SCREENS.length; i++) {
      $('screen-' + SCREENS[i]).hidden = SCREENS[i] !== name;
    }
    renderAll();
    // Headings take the focus for screen readers. The connect button does not: a stray Space or Enter must not
    // connect or disconnect.
    var f = document.querySelector('#screen-' + name + ' [data-focus]');
    if (f) f.focus();
    else if (document.activeElement) document.activeElement.blur();
  }

  function enterMain() {
    mainErr = null;
    phase = derive();
    mode = state.connected && (state.mode === 'iran' || state.mode === 'tor') ? state.mode : (prefs.mode === 'tor' ? 'tor' : 'iran');
    go('main');
    if (state.connected) runCheck();
  }

  function afterSignedOut() {
    seq++;
    state.signedIn = false;
    state.connected = false;
    state.nickname = '';
    phase = 'disconnected';
    mainErr = null;
    settingsBusy = false;
    errs.settings = null;
    errs.dialog = null;
    closeDialog('dlg-delete');
    clearMessage();
    go('welcome');
  }

  /* ---------- connection state machine ---------- */

  function doConnect(m) {
    var my = ++seq;
    mainErr = null;
    phase = 'connecting';
    renderAll();
    return call('Connect', m).then(function (c) {
      if (my !== seq) return;
      if (c === 'signed_out') {
        state.signedIn = false;
        state.connected = false;
        phase = 'disconnected';
        errs.welcome = { code: 'signed_out', fb: 'error_failed' };
        go('welcome');
        return;
      }
      if (c) {
        phase = 'failed';
        mainErr = { code: c, fb: 'connect_failed' };
        renderAll();
        return;
      }
      state.connected = true;
      state.killSwitch = true; // the helper answers "connected" only with the block in place
      state.mode = m;
      runCheck();
    });
  }

  function runCheck() {
    var my = ++seq;
    mainErr = null;
    phase = 'checking';
    renderAll();
    return api('Check').then(function (r) { return !!r; }, function () { return false; }).then(function (ok) {
      if (my !== seq) return;
      phase = ok ? 'connected' : 'no_internet';
      renderAll();
    });
  }

  function doDisconnect() {
    var my = ++seq;
    mainErr = null;
    phase = 'disconnecting';
    renderAll();
    return call('Disconnect').then(function (c) {
      if (my !== seq) return;
      if (!c) {
        state.connected = false;
        phase = derive();
        renderAll();
        return;
      }
      return refresh().then(function () {
        if (my !== seq) return;
        phase = derive();
        mainErr = { code: c, fb: 'error_failed' };
        renderAll();
      });
    });
  }

  function onConnectClick() {
    if (CONN.indexOf(phase) !== -1) doDisconnect();
    else if (phase === 'disconnected' || phase === 'failed') {
      if (prefs.rules) doConnect(mode);
      else openRules();
    }
  }

  function openRules() {
    errs.rules = null;
    renderAll();
    openDialog('dlg-rules');
    $('rules-cancel').focus(); // agreeing must be a choice, not a stray Enter
  }

  function onRulesAgree() {
    if (rulesBusy) return;
    rulesBusy = true;
    errs.rules = null;
    renderAll();
    call('AcceptRules').then(function (c) {
      rulesBusy = false;
      if (c) {
        errs.rules = { code: c, fb: 'error_failed' };
        renderAll();
        return;
      }
      prefs.rules = true;
      if (!$('dlg-rules').hasAttribute('open')) { renderAll(); return; } // closed with Esc meanwhile
      closeDialog('dlg-rules');
      if (phase === 'disconnected' || phase === 'failed') doConnect(mode);
    });
  }

  function onModeChange(e) {
    var m = e.target.value;
    if (m !== 'iran' && m !== 'tor') return;
    if (m === mode) return;
    mode = m;
    prefs.mode = m;
    savePrefs();
    if (CONN.indexOf(phase) !== -1) doConnect(m);
    else renderAll();
  }

  function onBlockedAction() {
    if (blockedBusy) return;
    blockedBusy = true;
    renderAll();
    call('Disconnect').then(function (c) {
      return refresh().then(function () {
        blockedBusy = false;
        if (c) mainErr = { code: c, fb: 'error_failed' };
        if (!isBusy() && phase !== 'failed') phase = derive();
        renderAll();
      });
    });
  }

  /* ---------- polling ---------- */

  function poll() {
    if (document.visibilityState !== 'visible' || isBusy() || pollBusy) return;
    pollBusy = true;
    var my = seq;
    api('State').then(function (s) { return s; }, function () { return null; }).then(function (s) {
      pollBusy = false;
      if (!s || typeof s !== 'object' || my !== seq || isBusy()) return;
      state = Object.assign({}, state, s);
      var inApp = screen === 'main' || screen === 'settings' || screen === 'message';
      if (!state.signedIn) {
        if (inApp) {
          phase = 'disconnected';
          mainErr = null;
          go('welcome');
          return;
        }
      } else if (inApp) {
        if (state.connected) {
          if (CONN.indexOf(phase) === -1) {
            if (state.mode === 'iran' || state.mode === 'tor') mode = state.mode;
            runCheck();
            return;
          }
        } else if (phase !== 'failed') {
          if (CONN.indexOf(phase) !== -1) mainErr = null;
          phase = derive();
        }
      }
      renderAll();
    });
  }

  /* ---------- sign in / nickname ---------- */

  function doSignIn() {
    if (signingIn) return;
    signingIn = true;
    errs.welcome = null;
    renderAll();
    $('btn-cancel-wait').focus();
    call('SignIn').then(function (c) {
      signingIn = false;
      if (c === '') {
        return refresh().then(function () {
          if (!state.nickname) go('nickname');
          else enterMain();
        });
      }
      if (c === 'nickname_required') {
        return refresh().then(function () { errs.nick = null; go('nickname'); });
      }
      if (c !== 'cancelled') errs.welcome = { code: c, fb: 'error_failed' };
      renderAll();
      $('btn-signin').focus();
    });
  }

  function doCancelSignIn() {
    api('CancelSignIn').catch(function () {});
  }

  var nickBusy = false;
  function onNickSubmit(e) {
    e.preventDefault();
    if (nickBusy) return;
    var input = $('nick-input');
    var v = input.value.trim();
    if (!/^[A-Za-z0-9_]{3,20}$/.test(v)) {
      errs.nick = { code: 'invalid_nickname', fb: 'nickname_hint' };
      renderAll();
      input.focus();
      return;
    }
    nickBusy = true;
    errs.nick = null;
    $('btn-nick-ok').disabled = true;
    renderAll();
    call('SetNickname', v).then(function (c) {
      nickBusy = false;
      $('btn-nick-ok').disabled = false;
      if (c) {
        errs.nick = { code: c, fb: 'error_failed' };
        renderAll();
        input.focus();
        return;
      }
      return refresh().then(function () {
        if (!state.nickname) state.nickname = v;
        enterMain();
      });
    });
  }

  function onNickCancel() {
    errs.nick = null;
    $('nick-input').value = '';
    go('welcome');
  }

  /* ---------- settings ---------- */

  function doSignOut() {
    if (settingsBusy) return;
    settingsBusy = true;
    errs.settings = null;
    renderAll();
    call('SignOut').then(function (c) {
      settingsBusy = false;
      if (c) {
        errs.settings = { code: c, fb: 'error_failed' };
        renderAll();
        return;
      }
      afterSignedOut();
    });
  }

  function openDelete() {
    errs.dialog = null;
    renderAll();
    openDialog('dlg-delete');
    $('dlg-cancel').focus();
  }

  function openDialog(id) {
    var d = $(id);
    if (typeof d.showModal === 'function') d.showModal();
    else d.setAttribute('open', '');
  }

  function closeDialog(id) {
    var d = $(id);
    if (!d.hasAttribute('open')) return;
    if (typeof d.close === 'function') d.close();
    else d.removeAttribute('open');
  }

  function doDelete() {
    if (settingsBusy) return;
    settingsBusy = true;
    errs.dialog = null;
    renderAll();
    call('DeleteAccount').then(function (c) {
      settingsBusy = false;
      if (c === 'not_deleted' || c === 'signed_out') {
        errs.welcome = { code: 'not_deleted', fb: 'error_failed' };
        afterSignedOut();
        return;
      }
      if (c) {
        errs.dialog = { code: c, fb: 'error_failed' };
        renderAll();
        return;
      }
      afterSignedOut();
    });
  }

  /* ---------- message ---------- */

  function clearMessage() {
    $('message-text').value = '';
    document.querySelector('[name="kind"][value="problem"]').checked = true;
    errs.message = null;
    sent = false;
  }

  function onMessageInput() {
    errs.message = null;
    sent = false;
    renderMessage();
  }

  function onMessageSend(e) {
    e.preventDefault();
    var text = $('message-text');
    if (sending || !text.value.trim()) return;
    sending = true;
    sent = false;
    errs.message = null;
    renderAll();
    call('SendMessage', document.querySelector('[name="kind"]:checked').value, text.value).then(function (c) {
      sending = false;
      if (c === 'signed_out') {
        errs.welcome = { code: c, fb: 'error_failed' };
        afterSignedOut();
        return;
      }
      if (c) {
        errs.message = { code: c, fb: 'error_failed' }; // the text stays for another try
      } else {
        clearMessage();
        sent = true;
      }
      renderAll();
    });
  }

  /* ---------- init ---------- */

  function bind() {
    $('btn-signin').addEventListener('click', doSignIn);
    $('btn-cancel-wait').addEventListener('click', doCancelSignIn);
    $('nick-form').addEventListener('submit', onNickSubmit);
    $('btn-nick-cancel').addEventListener('click', onNickCancel);
    $('btn-connect').addEventListener('click', onConnectClick);
    $('btn-retry').addEventListener('click', function () { if (phase === 'no_internet') runCheck(); });
    $('mode-iran').addEventListener('change', onModeChange);
    $('mode-tor').addEventListener('change', onModeChange);
    $('btn-settings').addEventListener('click', function () { go('settings'); });
    $('btn-back').addEventListener('click', function () { errs.settings = null; go('main'); });
    $('btn-source').addEventListener('click', function () { api('OpenSource').catch(function () {}); });
    $('btn-signout').addEventListener('click', doSignOut);
    $('btn-delete').addEventListener('click', openDelete);
    $('dlg-cancel').addEventListener('click', function () { closeDialog('dlg-delete'); });
    $('rules-ok').addEventListener('click', onRulesAgree);
    $('rules-cancel').addEventListener('click', function () { closeDialog('dlg-rules'); });
    $('btn-message').addEventListener('click', function () { sent = false; go('message'); });
    $('btn-message-back').addEventListener('click', function () { go('settings'); });
    $('message-text').addEventListener('input', onMessageInput);
    $('message-form').addEventListener('submit', onMessageSend);
    $('dlg-confirm').addEventListener('click', doDelete);
    $('dlg-delete').addEventListener('close', function () {
      errs.dialog = null;
      renderAll();
    });
    $('btn-update').addEventListener('click', function () { api('OpenDownloads').catch(function () {}); });
    $('btn-blocked').addEventListener('click', onBlockedAction);
    document.addEventListener('visibilitychange', function () {
      if (document.visibilityState === 'visible') poll();
    });
  }

  function checkVersion() {
    api('NewVersion').then(function (v) {
      newVersion = v ? String(v) : '';
      renderBanners();
    }, function () {});
  }

  function init() {
    bind();
    applyTexts();
    api('Prefs').then(function (p) {
      if (p && typeof p === 'object') prefs = Object.assign({}, prefs, p);
    }, function () {}).then(function () {
      mode = prefs.mode === 'tor' ? 'tor' : 'iran';
      return refresh();
    }).then(function () {
      if (!state.signedIn) go('welcome');
      else if (!state.nickname) go('nickname');
      else enterMain();
      checkVersion();
      setInterval(poll, 4000);
      setInterval(checkVersion, 6 * 60 * 60 * 1000);
    });
  }

  init();
})();
