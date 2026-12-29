//go:build windows

// Package setup installs, configures, pairs, updates and removes PC Hub. Every
// command except opening the dashboard needs administrator approval.
package setup

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"

	"github.com/pc-hub/pc-hub/internal/config"
	"github.com/pc-hub/pc-hub/internal/core"
	"github.com/pc-hub/pc-hub/internal/service"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	serviceWait = 30 * time.Second

	// Only administrators change anything; the network service may read.
	dataACL = `O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;` + core.NetServiceSID + `)`
	// Folders the network service writes to.
	writableACL = `O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;` + core.NetServiceSID + `)`
	// The core's audit log is out of the network service's reach.
	auditACL = `O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`
	// Low-integrity programs may not read these folders. The thumbnail worker is
	// one, and it runs as the network service.
	integrityLabel = `S:(ML;OICI;NRNWNX;;;ME)`
)

func programDir() string  { return filepath.Join(config.KnownFolder(windows.FOLDERID_ProgramFiles, `C:\Program Files`), "PCHub") }
func programPath() string { return filepath.Join(programDir(), "pc-hub.exe") }
func oldPath() string     { return filepath.Join(programDir(), "pc-hub.old.exe") }
func newPath() string     { return filepath.Join(programDir(), "pc-hub.new.exe") }
func shortcutPath() string {
	return filepath.Join(config.KnownFolder(windows.FOLDERID_ProgramData, `C:\ProgramData`), `Microsoft\Windows\Start Menu\Programs\PC Hub.lnk`)
}

func isElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

func shellOpen(verb, file, arguments string) error {
	pointers := make([]*uint16, 3)
	for i, text := range []string{verb, file, arguments} {
		pointer, err := windows.UTF16PtrFromString(text)
		if err != nil {
			return err
		}
		pointers[i] = pointer
	}
	return windows.ShellExecute(0, pointers[0], pointers[1], pointers[2], nil, windows.SW_SHOWNORMAL)
}

// elevate starts this program again after Windows asks for administrator approval.
func elevate(arguments ...string) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	line := ""
	for _, argument := range arguments {
		line += " " + syscall.EscapeArg(argument)
	}
	if err := shellOpen("runas", executable, line); err != nil {
		return fmt.Errorf("administrator approval is needed: %w", err)
	}
	fmt.Println("Continue in the new administrator window.")
	return nil
}

func currentUserSID() (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return user.User.Sid.String(), nil
}

func applyACL(path, sddl string) error {
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return err
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, owner, nil, dacl, nil)
}

func applyLabel(path string) error {
	descriptor, err := windows.SecurityDescriptorFromString(integrityLabel)
	if err != nil {
		return err
	}
	label, _, err := descriptor.SACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.LABEL_SECURITY_INFORMATION, nil, nil, nil, label)
}

// checkOwner refuses a data folder that a normal user prepared in advance: its
// contents could be links or files of their choosing.
func checkOwner(path string) error {
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		return nil
	}
	if err != nil {
		return err
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return err
	}
	if owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) || owner.IsWellKnown(windows.WinLocalSystemSid) {
		return nil
	}
	return fmt.Errorf("%s already exists and was not created by setup; look at it, remove it, and run setup again", path)
}

func prepareDataDir() error {
	root := config.DefaultDataDir()
	if err := checkOwner(root); err != nil {
		return err
	}
	for _, folder := range []struct{ name, sddl string }{
		{"", dataACL}, {"audit", auditACL}, {"logs", writableACL}, {"tsnet-state", writableACL},
		{"data", writableACL}, {"cache", writableACL},
	} {
		path := filepath.Join(root, folder.name)
		if err := os.MkdirAll(path, 0700); err != nil {
			return err
		}
		if err := errors.Join(applyACL(path, folder.sddl), applyLabel(path)); err != nil {
			return fmt.Errorf("protect %s: %w", path, err)
		}
	}
	return nil
}

func copyFile(from, to string) error {
	source, err := os.Open(from)
	if err != nil {
		return err
	}
	defer source.Close()
	target, err := os.Create(to)
	if err != nil {
		return err
	}
	_, err = io.Copy(target, source)
	return errors.Join(err, target.Close())
}

func hashFile(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// verifySignature checks that a certificate trusted by this PC signed the file.
func verifySignature(path string) error {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	file := windows.WinTrustFileInfo{FilePath: name}
	file.Size = uint32(unsafe.Sizeof(file))
	data := windows.WinTrustData{
		UIChoice:                        windows.WTD_UI_NONE,
		RevocationChecks:                windows.WTD_REVOKE_NONE,
		UnionChoice:                     windows.WTD_CHOICE_FILE,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&file),
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
	}
	data.Size = uint32(unsafe.Sizeof(data))
	result := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &data)
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	_ = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &data)
	return result
}

func createShortcut() error {
	// The script is fixed; the two paths come from Windows itself.
	const script = `$s = (New-Object -ComObject WScript.Shell).CreateShortcut($env:PCHUB_LINK); $s.TargetPath = $env:PCHUB_TARGET; $s.Save()`
	windowsDir, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		return err
	}
	command := exec.Command(filepath.Join(windowsDir, `System32\WindowsPowerShell\v1.0\powershell.exe`),
		"-NoProfile", "-NonInteractive", "-Command", script)
	command.Env = []string{"SystemRoot=" + windowsDir, "PCHUB_LINK=" + shortcutPath(), "PCHUB_TARGET=" + programPath()}
	return command.Run()
}

// services lists both services; the core starts first.
var services = []struct {
	name, mode string
	config     mgr.Config
}{
	{service.CoreName, "core", mgr.Config{
		DisplayName: "PC Hub Core", Description: "Checks file policy and manages processes for PC Hub. Opens no network port.",
	}},
	{service.NetName, "net", mgr.Config{
		DisplayName: "PC Hub Network", Description: "Dashboard, index and private network for PC Hub. Runs with low rights.",
		ServiceStartName: `NT SERVICE\` + service.NetName,
	}},
}

func createServices() error {
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	for _, item := range services {
		if existing, err := manager.OpenService(item.name); err == nil {
			existing.Close()
			continue
		}
		item.config.StartType = mgr.StartAutomatic
		created, err := manager.CreateService(item.name, programPath(), item.config, item.mode)
		if err != nil {
			return fmt.Errorf("create %s: %w", item.name, err)
		}
		restart := func(wait time.Duration) mgr.RecoveryAction {
			return mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: wait}
		}
		if item.name == service.NetName {
			err = onlyPrivilege(created.Handle, "SeChangeNotifyPrivilege")
		}
		err = errors.Join(err,
			created.SetRecoveryActions([]mgr.RecoveryAction{restart(5 * time.Second), restart(30 * time.Second), restart(time.Minute)}, 24*60*60),
			created.SetRecoveryActionsOnNonCrashFailures(true),
			created.Close(),
		)
		if err != nil {
			return fmt.Errorf("configure %s: %w", item.name, err)
		}
	}
	return nil
}

// onlyPrivilege makes Windows start a service without its other privileges.
// Services normally get SeImpersonatePrivilege, a known way to become SYSTEM.
func onlyPrivilege(handle windows.Handle, name string) error {
	list, err := windows.UTF16FromString(name)
	if err != nil {
		return err
	}
	list = append(list, 0) // the list ends with an empty string
	info := struct{ required *uint16 }{&list[0]}
	return windows.ChangeServiceConfig2(handle, windows.SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, (*byte)(unsafe.Pointer(&info)))
}

func startServices() error {
	return eachService(false, func(name string, item *mgr.Service) error {
		if err := item.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			return fmt.Errorf("start %s: %w", name, err)
		}
		return nil
	})
}

func stopServices() error {
	return eachService(true, func(name string, item *mgr.Service) error {
		if _, err := item.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return fmt.Errorf("stop %s: %w", name, err)
		}
		for deadline := time.Now().Add(serviceWait); ; time.Sleep(200 * time.Millisecond) {
			status, err := item.Query()
			if err != nil {
				return err
			}
			if status.State == svc.Stopped {
				return nil
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("%s did not stop", name)
			}
		}
	})
}

func deleteServices() error {
	return eachService(true, func(name string, item *mgr.Service) error {
		if err := item.Delete(); err != nil {
			return fmt.Errorf("remove %s: %w", name, err)
		}
		return nil
	})
}

// eachService acts on the installed services, in reverse order when stopping.
func eachService(reverse bool, act func(string, *mgr.Service) error) error {
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	for i := range services {
		if reverse {
			i = len(services) - 1 - i
		}
		item, err := manager.OpenService(services[i].name)
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			continue
		}
		if err != nil {
			return err
		}
		err = act(services[i].name, item)
		item.Close()
		if err != nil {
			return err
		}
	}
	return nil
}
