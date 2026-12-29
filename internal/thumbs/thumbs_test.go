//go:build windows

package thumbs

import (
	"bytes"
	"context"
	"encoding/binary"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// The test binary doubles as the worker, as pc-hub.exe does.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == WorkerArg {
		first := make([]byte, 5)
		n, _ := io.ReadFull(os.Stdin, first)
		switch string(first[:n]) {
		case "CRASH":
			panic("worker crash")
		case "TOKEN":
			reportToken()
		}
		if RunWorker(io.MultiReader(bytes.NewReader(first[:n]), os.Stdin), os.Stdout) != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// reportToken answers with a JPEG header when the worker can write nothing
// in the user's temporary folder.
func reportToken() {
	if os.WriteFile(os.Getenv("SystemRoot")+`\Temp\pc-hub-worker-test`, nil, 0600) == nil {
		os.Exit(1)
	}
	if windows.GetCurrentProcessToken().IsElevated() {
		os.Exit(1)
	}
	var label [64]byte
	var size uint32
	if windows.GetTokenInformation(windows.GetCurrentProcessToken(), windows.TokenIntegrityLevel, &label[0], 64, &size) != nil ||
		binary.LittleEndian.Uint32(label[size-4:]) != 0x1000 { // low integrity
		os.Exit(1)
	}
	os.Stdout.Write([]byte{0xFF, 0xD8, 0xFF})
	os.Exit(0)
}

func picture(width, height int) *image.RGBA {
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := range height {
		for x := range width {
			shade := color.RGBA{R: 255, A: 255} // left half red, right half blue
			if x >= width/2 {
				shade = color.RGBA{B: 255, A: 255}
			}
			img.SetRGBA(x, y, shade)
		}
	}
	return img
}

func withOrientation(t *testing.T, orientation byte) []byte {
	t.Helper()
	var plain bytes.Buffer
	if err := jpeg.Encode(&plain, picture(800, 400), nil); err != nil {
		t.Fatal(err)
	}
	exif := []byte("Exif\x00\x00MM\x00\x2A\x00\x00\x00\x08\x00\x01\x01\x12\x00\x03\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00")
	exif[6+8+2+9] = orientation
	segment := append([]byte{0xFF, 0xE1, 0, byte(len(exif) + 2)}, exif...)
	return append(append([]byte{0xFF, 0xD8}, segment...), plain.Bytes()[2:]...)
}

func TestWorkerRotatesAndShrinks(t *testing.T) {
	data, err := generate(context.Background(), bytes.NewReader(withOrientation(t, 6)), false)
	if err != nil {
		t.Fatal(err)
	}
	thumb, err := jpeg.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if size := thumb.Bounds().Size(); size != (image.Point{X: 160, Y: 320}) {
		t.Fatalf("size = %v", size)
	}
	// Orientation 6 turns the picture clockwise, so the left edge is on top.
	if r, _, b, _ := thumb.At(80, 20).RGBA(); r < b {
		t.Fatal("picture is the wrong way up")
	}
}

func TestWorkerIsRestricted(t *testing.T) {
	if _, err := generate(context.Background(), strings.NewReader("TOKEN"), false); err != nil {
		t.Fatalf("worker is not low integrity: %v", err)
	}
}

func TestDamagedImagesOnlyFailTheWorker(t *testing.T) {
	var valid bytes.Buffer
	if err := png.Encode(&valid, picture(50, 50)); err != nil {
		t.Fatal(err)
	}
	huge := bytes.Clone(valid.Bytes())
	binary.BigEndian.PutUint32(huge[16:], 100_000)
	binary.BigEndian.PutUint32(huge[20:], 100_000)
	for name, data := range map[string][]byte{
		"empty": {}, "text": []byte("not an image"), "truncated": valid.Bytes()[:60],
		"huge dimensions": huge, "crash": []byte("CRASH"), "too many bytes": make([]byte, MaxSourceBytes+10),
	} {
		if _, err := generate(context.Background(), bytes.NewReader(data), false); err == nil {
			t.Errorf("%s gave a thumbnail", name)
		}
	}
}

func TestCacheRemembersFailuresAndSweeps(t *testing.T) {
	cache, err := NewCache(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	opened := 0
	for range 2 {
		_, err := cache.Make(context.Background(), "bad", 1, "jpg", func() (io.ReadCloser, error) {
			opened++
			return io.NopCloser(strings.NewReader("broken")), nil
		})
		if err != ErrNoThumbnail {
			t.Fatalf("err = %v", err)
		}
	}
	if opened != 1 {
		t.Fatalf("broken file was read %d times", opened)
	}
	for age, id := range []string{"newest", "older", "oldest", "purged"} {
		if err := cache.Put(id, 1, make([]byte, 100)); err != nil {
			t.Fatal(err)
		}
		when := time.Now().Add(-time.Duration(age) * time.Hour)
		if err := os.Chtimes(cache.path(id, 1), when, when); err != nil {
			t.Fatal(err)
		}
	}
	if err := cache.sweep(func(id string) bool { return id != "purged" }, 200); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]bool{"newest": true, "older": true, "oldest": false, "purged": false} {
		if _, cached := cache.Get(id, 1); cached != want {
			t.Errorf("%s cached = %v, want %v", id, cached, want)
		}
	}
}
