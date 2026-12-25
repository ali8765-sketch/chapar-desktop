package winsvc

import "testing"

func TestTheServiceProgramMustBeInProgramFiles(t *testing.T) {
	const programs = `C:\Program Files`
	for path, want := range map[string]bool{
		`C:\Program Files\Chapar\chapar-helper.exe`:          true,
		`c:\PROGRAM FILES\chapar\chapar-helper.exe`:          true,
		`C:\Program Files`:                                   false,
		`C:\Program Files (x86)\Chapar\chapar-helper.exe`:    false,
		`C:\Program Files\..\Users\Public\chapar-helper.exe`: false,
		`C:\Users\Public\chapar-helper.exe`:                  false,
		`D:\Program Files\Chapar\chapar-helper.exe`:          false,
	} {
		if got := inside(programs, path); got != want {
			t.Errorf("%s: %v, want %v", path, got, want)
		}
	}
}
