//go:build windows

package setup

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pc-hub/pc-hub/internal/config"
	"github.com/pc-hub/pc-hub/internal/core"
	"github.com/pc-hub/pc-hub/internal/hub"
	"github.com/pc-hub/pc-hub/internal/mesh"
	"github.com/pc-hub/pc-hub/internal/pipe"
	"golang.org/x/sys/windows"
)

var signInPipe = &pipe.Client{Name: hub.SignInPipeName, Owner: core.NetServiceSID, Timeout: 10 * time.Second}

// Windows would run a program if a link named one.
var dashboardLink = regexp.MustCompile(`^http://127\.0\.0\.1:8080/#[A-Za-z0-9_-]+$`)

// Open shows the dashboard to the signed-in owner.
func Open() error {
	var link struct {
		URL string `json:"url"`
	}
	if err := signInPipe.Call("sign_in", nil, &link); err != nil {
		return errors.New("PC Hub is not running for this Windows user; run: pc-hub setup")
	}
	if !dashboardLink.MatchString(link.URL) {
		return errors.New("PC Hub returned an unexpected dashboard link")
	}
	return shellOpen("open", link.URL, "")
}

// Main runs one command. Commands that change this PC restart themselves with
// administrator rights first.
func Main(arguments []string) error {
	if len(arguments) == 0 {
		return Open()
	}
	commands := map[string]struct {
		arguments int
		run       func(*prompt, []string) error
	}{
		"setup":     {1, runSetup}, // the owner's SID, added below
		"pair":      {0, runPair},
		"unpair":    {1, runUnpair},
		"update":    {2, runUpdate},
		"rollback":  {0, runRollback},
		"uninstall": {0, runUninstall},
	}
	name := arguments[0]
	command, known := commands[name]
	if known && name == "setup" && len(arguments) == 1 {
		// Taken before elevation: the administrator may be a different user.
		sid, err := currentUserSID()
		if err != nil {
			return err
		}
		arguments = append(arguments, sid)
	}
	if known && name == "update" && len(arguments) == 3 {
		path, err := filepath.Abs(arguments[1])
		if err != nil {
			return err
		}
		arguments = []string{name, path, arguments[2]}
	}
	if !known || len(arguments) != command.arguments+1 {
		return errors.New(`usage:
  pc-hub                          open the dashboard
  pc-hub setup                    install, or change this PC's settings
  pc-hub pair                     trust another PC
  pc-hub unpair <name>            stop trusting a PC at once
  pc-hub update <file> <sha256>   install a new signed build
  pc-hub rollback                 return to the previous build
  pc-hub uninstall                remove PC Hub from this PC`)
	}
	if !isElevated() {
		return elevate(arguments...)
	}
	input := &prompt{in: bufio.NewReader(os.Stdin), out: os.Stdout}
	err := command.run(input, arguments[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "failed:", err)
	}
	input.ask("Press Enter to close", "")
	return err
}

type prompt struct {
	in  *bufio.Reader
	out io.Writer
}

func (p *prompt) ask(question, initial string) string {
	if initial != "" {
		question += " [" + initial + "]"
	}
	fmt.Fprint(p.out, question+": ")
	line, _ := p.in.ReadString('\n')
	if line = strings.TrimSpace(line); line != "" {
		return line
	}
	return initial
}

func (p *prompt) yes(question string, initial bool) bool {
	text := "no"
	if initial {
		text = "yes"
	}
	return strings.HasPrefix(strings.ToLower(p.ask(question+" (yes/no)", text)), "y")
}

func (p *prompt) choose(question string, options []string, initial string) (string, error) {
	for range 5 {
		if answer := p.ask(question+" ("+strings.Join(options, ", ")+")", initial); slices.Contains(options, answer) {
			return answer, nil
		}
	}
	return "", errors.New("no valid answer")
}

func defaultConfig() config.Config {
	host, _ := os.Hostname()
	return config.Config{
		Device:        config.Device{Name: host, Role: "peer"},
		Listen:        "127.0.0.1:8080",
		AccessMode:    "allow_selected",
		Tailnet:       config.Tailnet{PinnedDeviceKeys: map[string]string{}},
		AutomaticTrim: config.AutomaticTrim{ThresholdPercent: 85},
		DataDir:       config.DefaultDataDir(),
		Log:           config.Log{MaxBytes: 10 << 20, MaxFiles: 3},
	}
}

// askConfig fills in the settings a person has to choose.
func askConfig(p *prompt, cfg config.Config) (config.Config, error) {
	var err error
	cfg.Device.Name = p.ask("Name of this PC", cfg.Device.Name)
	role := cfg.Device.Role
	if cfg.Device.Role, err = p.choose("Role: the Laptop is the controller, every other PC is a peer",
		[]string{"controller", "peer"}, cfg.Device.Role); err != nil {
		return cfg, err
	}
	if cfg.Device.Role != role && len(cfg.Tailnet.PinnedDeviceKeys) > 0 {
		// The PCs a Laptop controls must not become the controllers of a peer.
		cfg.Tailnet.PinnedDeviceKeys = map[string]string{}
		fmt.Fprintln(p.out, "The role changed, so this PC is no longer paired with any other PC.")
	}
	if cfg.AccessMode, err = p.choose("Files other PCs may see",
		[]string{"allow_all", "allow_selected", "no_file_access"}, cfg.AccessMode); err != nil {
		return cfg, err
	}
	if cfg.AccessMode == "allow_selected" {
		if len(cfg.SelectedFolders) == 0 || !p.yes("Keep sharing "+strings.Join(cfg.SelectedFolders, "; "), true) {
			cfg.SelectedFolders = []string{}
			for {
				folder := p.ask("Folder to share (empty line to finish)", "")
				if folder == "" {
					break
				}
				if info, err := os.Stat(folder); err != nil || !info.IsDir() || !filepath.IsAbs(folder) {
					fmt.Fprintln(p.out, "That is not a folder with a full path.")
					continue
				}
				final, err := core.FinalFolder(folder)
				if err != nil {
					fmt.Fprintln(p.out, "That folder is not on a drive of this PC.")
					continue
				}
				fmt.Fprintln(p.out, "Sharing", final)
				cfg.SelectedFolders = append(cfg.SelectedFolders, final)
			}
		}
	}
	if cfg.SelectedFolders == nil {
		cfg.SelectedFolders = []string{}
	}
	cfg.KeepAwake = p.yes("Keep this PC awake while plugged in", cfg.KeepAwake)
	cfg.Tailnet.Hostname = hostname(cfg.Device.Name)
	return cfg, cfg.Validate()
}

// hostname turns a device name into a valid tailnet host name.
func hostname(name string) string {
	clean := strings.Map(func(r rune) rune {
		if r == '.' || r == '_' {
			return '-'
		}
		return r
	}, strings.ToLower("pc-hub-"+name))
	return strings.Trim(clean[:min(63, len(clean))], "-")
}

func saveConfig(path string, cfg config.Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path+".new", data, 0600); err != nil {
		return err
	}
	return os.Rename(path+".new", path)
}

// confirmSignature lets a person knowingly accept an unsigned build.
func confirmSignature(p *prompt, path string) error {
	err := verifySignature(path)
	if err == nil {
		return nil
	}
	fmt.Fprintf(p.out, "WARNING: this PC does not trust the signature of this build (%v).\n", err)
	if p.ask("Type UNSIGNED to use it anyway", "") != "UNSIGNED" {
		return errors.New("build is not signed by a trusted certificate")
	}
	return nil
}

func runSetup(p *prompt, arguments []string) error {
	path := config.DefaultPath()
	cfg, err := config.Load(path)
	if errors.Is(err, os.ErrNotExist) {
		cfg = defaultConfig()
	} else if err != nil {
		return err
	}
	cfg.OwnerSID = arguments[0]
	if err := checkOwner(config.DefaultDataDir()); err != nil {
		return err
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	if cfg, err = askConfig(p, cfg); err != nil {
		return err
	}
	installed := strings.EqualFold(executable, programPath())
	if !installed {
		if err := os.MkdirAll(programDir(), 0755); err != nil {
			return err
		}
		// Checked after copying: nobody but administrators can swap the copy.
		if err := copyFile(executable, newPath()); err != nil {
			return err
		}
		if err := confirmSignature(p, newPath()); err != nil {
			os.Remove(newPath())
			return err
		}
	}
	if err := stopServices(); err != nil {
		return err
	}
	if !installed {
		if err := os.Rename(newPath(), programPath()); err != nil {
			return err
		}
	}
	if err := prepareDataDir(); err != nil {
		return err
	}
	if err := saveConfig(path, cfg); err != nil {
		return err
	}
	if err := createServices(); err != nil {
		return err
	}
	if err := startAndCheck(); err != nil {
		return err
	}
	if err := createShortcut(); err != nil {
		fmt.Fprintln(p.out, "Start menu shortcut was not created:", err)
	}
	state, err := waitForTailnet(p)
	if err != nil {
		return err
	}
	fmt.Fprintf(p.out, "\nInstalled. This PC's key:\n  %s\nCompare it with the key shown on the other PC when you pair.\n\n", state.Key)
	if cfg.Device.Role == "peer" && len(cfg.Tailnet.PinnedDeviceKeys) > 0 {
		return nil
	}
	if p.yes("Pair with another PC now", true) {
		return runPair(p, nil)
	}
	return nil
}

func waitForTailnet(p *prompt) (mesh.State, error) {
	shown := ""
	for deadline := time.Now().Add(15 * time.Minute); time.Now().Before(deadline); time.Sleep(2 * time.Second) {
		var state mesh.State
		if signInPipe.Call("state", nil, &state) != nil {
			continue
		}
		if state.Running {
			return state, nil
		}
		if state.AuthURL != "" && state.AuthURL != shown {
			shown = state.AuthURL
			fmt.Fprintf(p.out, "\nSign this PC in to your tailnet. Open this link in your browser:\n  %s\n", shown)
		}
	}
	return mesh.State{}, errors.New("this PC did not join the tailnet; run setup again, or see logs\\net.log")
}

func runPair(p *prompt, _ []string) error {
	cfg, err := config.Load(config.DefaultPath())
	if err != nil {
		return err
	}
	state, err := waitForTailnet(p)
	if err != nil {
		return err
	}
	fmt.Fprintf(p.out, "This PC's key:\n  %s\n", state.Key)
	if cfg, err = choosePins(p, cfg, state.Tagged); err != nil {
		return err
	}
	return applyConfig(cfg)
}

// choosePins asks about every tagged device that is not trusted yet.
func choosePins(p *prompt, cfg config.Config, nodes []mesh.Node) (config.Config, error) {
	peer := cfg.Device.Role == "peer"
	if peer && len(cfg.Tailnet.PinnedDeviceKeys) > 0 {
		return cfg, errors.New("this PC already has a controller; unpair it first")
	}
	changed := false
	for _, node := range nodes {
		if slices.Contains(mapValues(cfg.Tailnet.PinnedDeviceKeys), node.Key) {
			continue
		}
		fmt.Fprintf(p.out, "\nFound %q with key\n  %s\n", node.Name, node.Key)
		if peer {
			fmt.Fprintln(p.out, "Pair ONLY your Laptop here: a paired device can open shared files and end processes.")
		}
		if !p.yes("Does that PC show exactly the same key, and do you want to pair it", false) {
			continue
		}
		name := p.ask("Name for it", strings.TrimPrefix(node.Name, "pc-hub-"))
		if _, taken := cfg.Tailnet.PinnedDeviceKeys[name]; taken {
			return cfg, fmt.Errorf("%s is already paired; unpair it first", name)
		}
		cfg.Tailnet.PinnedDeviceKeys[name] = node.Key
		changed = true
		if peer {
			break
		}
	}
	if !changed {
		return cfg, errors.New("nothing paired; set up the other PC first, then run: pc-hub pair")
	}
	return cfg, cfg.Validate()
}

func mapValues(values map[string]string) []string {
	var list []string
	for _, value := range values {
		list = append(list, value)
	}
	return list
}

func runUnpair(p *prompt, arguments []string) error {
	cfg, err := config.Load(config.DefaultPath())
	if err != nil {
		return err
	}
	if _, ok := cfg.Tailnet.PinnedDeviceKeys[arguments[0]]; !ok {
		return fmt.Errorf("%s is not paired", arguments[0])
	}
	delete(cfg.Tailnet.PinnedDeviceKeys, arguments[0])
	return applyConfig(cfg)
}

func applyConfig(cfg config.Config) error {
	if err := saveConfig(config.DefaultPath(), cfg); err != nil {
		return err
	}
	if err := stopServices(); err != nil {
		return err
	}
	if err := startServices(); err != nil {
		return err
	}
	fmt.Println("Saved. PC Hub was restarted.")
	return nil
}

func runUpdate(p *prompt, arguments []string) error {
	if _, err := os.Stat(programPath()); err != nil {
		return errors.New("PC Hub is not installed; run: pc-hub setup")
	}
	if err := copyFile(arguments[0], newPath()); err != nil {
		return err
	}
	hash, err := hashFile(newPath())
	if err == nil && !strings.EqualFold(hash, arguments[1]) {
		err = fmt.Errorf("the file's SHA-256 is %s, not the recorded one", hash)
	}
	if err == nil {
		err = confirmSignature(p, newPath())
	}
	if err != nil {
		os.Remove(newPath())
		return err
	}
	if err := stopServices(); err != nil {
		return err
	}
	if err := swapIn(newPath(), programPath(), oldPath()); err != nil {
		return errors.Join(err, startServices())
	}
	if err := startAndCheck(); err != nil {
		return errors.Join(fmt.Errorf("the new build did not start: %w", err), runRollback(p, nil))
	}
	fmt.Fprintln(p.out, "Updated. To return to the previous build, run: pc-hub rollback")
	return nil
}

// swapIn puts next in place and keeps the current file as old.
func swapIn(next, current, old string) error {
	if err := os.Rename(current, old); err != nil {
		return err
	}
	if err := os.Rename(next, current); err != nil {
		return errors.Join(err, os.Rename(old, current))
	}
	return nil
}

func startAndCheck() error {
	if err := startServices(); err != nil {
		return err
	}
	var err error
	for range 30 {
		var state mesh.State
		var pong string
		err = errors.Join(signInPipe.Call("state", nil, &state), (&pipe.Client{}).Call("ping", nil, &pong))
		if err == nil {
			return nil
		}
		time.Sleep(time.Second)
	}
	return err
}

func runRollback(p *prompt, _ []string) error {
	if _, err := os.Stat(oldPath()); err != nil {
		return errors.New("there is no previous build")
	}
	if err := stopServices(); err != nil {
		return err
	}
	// The build being left becomes pc-hub.old.exe, so a rollback can be undone.
	if err := os.Rename(oldPath(), newPath()); err != nil {
		return err
	}
	if err := swapIn(newPath(), programPath(), oldPath()); err != nil {
		return err
	}
	if err := startAndCheck(); err != nil {
		return err
	}
	fmt.Fprintln(p.out, "The previous build is running.")
	return nil
}

func runUninstall(p *prompt, _ []string) error {
	if !p.yes("Remove PC Hub from this PC", false) {
		return errors.New("cancelled")
	}
	if err := stopServices(); err != nil {
		return err
	}
	if err := deleteServices(); err != nil {
		return err
	}
	_ = os.Remove(shortcutPath())
	data := config.DefaultDataDir()
	fmt.Fprintf(p.out, "%s holds the settings, file index, thumbnails, logs and tailnet identity. Your own files are not in it.\n", data)
	if p.ask("Type DELETE to delete it for good, or press Enter to keep it", "") == "DELETE" {
		if err := checkOwner(data); err != nil {
			return err
		}
		if err := os.RemoveAll(data); err != nil {
			return err
		}
	}
	for _, path := range []string{oldPath(), newPath(), programPath(), programDir()} {
		if os.Remove(path) == nil {
			continue
		}
		if name, err := windows.UTF16PtrFromString(path); err == nil { // in use: this program is running from it
			_ = windows.MoveFileEx(name, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
		}
	}
	fmt.Fprintln(p.out, "Removed. Program files still in use disappear at the next restart.")
	fmt.Fprintln(p.out, "Also delete this PC in the Tailscale admin console, and unpair it on your other PCs.")
	return nil
}
