//go:build windows

package thumbs

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// WorkerArg is the command line argument that selects RunWorker.
const WorkerArg = "thumb-worker"

// videoHandleEnv tells the worker which inherited handle is the video.
const videoHandleEnv = "PC_HUB_VIDEO"

const (
	workerTimeout  = 10 * time.Second
	workerMemory   = 768 << 20
	maxOutputBytes = 1 << 20
)

var procCreateRestrictedToken = windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateRestrictedToken")

// generate runs the worker with no privileges, low integrity, a memory limit
// and a time limit. A crash or hang there never reaches this process.
// A video must be an *os.File: it is too large to copy, so the worker gets a
// read-only handle to it instead.
func generate(ctx context.Context, source io.Reader, video bool) ([]byte, error) {
	executable, err := os.Executable()
	if err != nil {
		return nil, err
	}
	token, err := lowToken()
	if err != nil {
		return nil, err
	}
	defer token.Close()
	job, err := limitedJob()
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(job) // ends the worker if it is still running

	ctx, cancel := context.WithTimeout(ctx, workerTimeout)
	defer cancel()
	command := exec.CommandContext(ctx, executable, WorkerArg)
	command.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot")}
	command.SysProcAttr = &syscall.SysProcAttr{
		Token:         syscall.Token(token),
		CreationFlags: windows.CREATE_NO_WINDOW | windows.BELOW_NORMAL_PRIORITY_CLASS,
	}
	if video {
		file, ok := source.(*os.File)
		if !ok {
			return nil, errors.New("video source is not a file")
		}
		shared, err := readOnlyHandle(file)
		if err != nil {
			return nil, err
		}
		defer windows.CloseHandle(shared)
		command.SysProcAttr.AdditionalInheritedHandles = []syscall.Handle{syscall.Handle(shared)}
		command.Env = append(command.Env, videoHandleEnv+"="+strconv.FormatUint(uint64(shared), 10))
	}
	input, err := command.StdinPipe()
	if err != nil {
		return nil, err
	}
	output := &limitedBuffer{}
	command.Stdout = output
	if err := command.Start(); err != nil {
		return nil, err
	}
	// The worker waits for input, so it is inside the job before it sees any.
	if err := assign(job, command.Process.Pid); err != nil {
		_ = command.Process.Kill()
		_ = command.Wait()
		return nil, err
	}
	if !video {
		_, _ = io.Copy(input, source) // a worker that stops early is reported by Wait
	}
	input.Close()
	if err := command.Wait(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if !bytes.HasPrefix(output.Bytes(), []byte{0xFF, 0xD8, 0xFF}) {
		return nil, errors.New("worker returned no thumbnail")
	}
	return output.Bytes(), nil
}

// readOnlyHandle makes a handle the worker can inherit but not write through. It
// asks for exactly the rights the core grants, because Windows refuses to add any.
func readOnlyHandle(file *os.File) (windows.Handle, error) {
	var shared windows.Handle
	err := windows.DuplicateHandle(windows.CurrentProcess(), windows.Handle(file.Fd()), windows.CurrentProcess(),
		&shared, windows.FILE_READ_DATA|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE, true, 0)
	return shared, err
}

type limitedBuffer struct{ bytes.Buffer }

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > maxOutputBytes {
		return 0, errTooLarge
	}
	return b.Buffer.Write(p)
}

func lowToken() (windows.Token, error) {
	var own, restricted windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(),
		windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY|windows.TOKEN_ASSIGN_PRIMARY|windows.TOKEN_ADJUST_DEFAULT, &own); err != nil {
		return 0, err
	}
	defer own.Close()
	const disableMaxPrivilege = 1
	if ok, _, err := procCreateRestrictedToken.Call(uintptr(own), disableMaxPrivilege, 0, 0, 0, 0, 0, 0,
		uintptr(unsafe.Pointer(&restricted))); ok == 0 {
		return 0, err
	}
	low, err := windows.CreateWellKnownSid(windows.WinLowLabelSid)
	if err == nil {
		label := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{Sid: low, Attributes: windows.SE_GROUP_INTEGRITY}}
		err = windows.SetTokenInformation(restricted, windows.TokenIntegrityLevel, (*byte)(unsafe.Pointer(&label)), label.Size())
	}
	if err != nil {
		restricted.Close()
		return 0, err
	}
	return restricted, nil
}

func limitedJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{ProcessMemoryLimit: workerMemory}
	limits.BasicLimitInformation.ActiveProcessLimit = 1
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY |
		windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS | windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}

func assign(job windows.Handle, pid int) error {
	process, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(process)
	return windows.AssignProcessToJobObject(job, process)
}
