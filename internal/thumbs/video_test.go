//go:build windows

package thumbs

import (
	"bytes"
	"context"
	"encoding/binary"
	"image"
	"image/jpeg"
	"os"
	"path/filepath"
	"testing"

	"github.com/gen2brain/h265/heic"
	"golang.org/x/sys/windows"
)

func size(t *testing.T, data []byte) image.Point {
	t.Helper()
	thumb, err := jpeg.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	return thumb.Bounds().Size()
}

func TestHEICThumbnail(t *testing.T) {
	var photo bytes.Buffer
	if err := heic.Encode(&photo, picture(640, 320)); err != nil {
		t.Fatal(err)
	}
	data, err := generate(context.Background(), &photo, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := size(t, data); got != (image.Point{X: 320, Y: 160}) {
		t.Fatalf("size = %v", got)
	}
	thumb, _ := jpeg.Decode(bytes.NewReader(data))
	if r, _, b, _ := thumb.At(40, 80).RGBA(); r < 3*b {
		t.Fatal("left half is not red")
	}
}

// A header may claim a small picture while the coded one is over the limit.
func TestHEICHeaderCannotHideItsSize(t *testing.T) {
	claim := func(w, h uint32) []byte { return binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, w), h) }
	for name, tile := range map[string]int{"single picture": 0, "tiles": 128} {
		var photo bytes.Buffer
		if err := heic.Encode(&photo, picture(640, 320), heic.EncodeOptions{Tile: tile}); err != nil {
			t.Fatal(err)
		}
		if _, err := decodeHEIC(photo.Bytes(), 640*384); err != nil {
			t.Errorf("%s within the limit: %v", name, err)
		}
		data := bytes.ReplaceAll(photo.Bytes(), claim(640, 320), claim(64, 64))
		if config, err := heic.DecodeConfig(bytes.NewReader(data)); err != nil || config.Width != 64 {
			t.Fatalf("%s: config = %+v, %v", name, config, err)
		}
		if _, err := decodeHEIC(data, 640*320-1); err == nil {
			t.Errorf("%s over the limit was decoded", name)
		}
	}
}

// videoThumb writes data to a file, because videos are only read by handle.
func videoThumb(t *testing.T, data []byte) ([]byte, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "video")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	// The rights of a handle that comes from the core (core.Server.openFor).
	var handle windows.Handle
	if err := windows.DuplicateHandle(windows.CurrentProcess(), windows.Handle(file.Fd()), windows.CurrentProcess(), &handle,
		windows.FILE_READ_DATA|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE, false, 0); err != nil {
		t.Fatal(err)
	}
	fromCore := os.NewFile(uintptr(handle), path)
	defer fromCore.Close()
	return generate(context.Background(), fromCore, true)
}

func clip(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestVideoThumbnails(t *testing.T) {
	for _, name := range []string{"h264.mp4", "hevc.mp4", "h264.mkv"} {
		data, err := videoThumb(t, clip(t, name))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := size(t, data); got.X < got.Y || got.X < 32 {
			t.Errorf("%s: size = %v", name, got)
		}
	}
}

func TestVideoHeldUprightIsRotated(t *testing.T) {
	data := clip(t, "h264.mp4")
	header := bytes.Index(data, []byte("tkhd"))
	if header < 0 || data[header+4] != 0 {
		t.Fatal("clip has no version 0 track header")
	}
	matrix := data[header+4+40:]
	for offset, value := range map[int]int32{0: 0, 4: 1 << 16, 12: -1 << 16, 16: 0} {
		binary.BigEndian.PutUint32(matrix[offset:], uint32(value))
	}
	thumb, err := videoThumb(t, data)
	if err != nil {
		t.Fatal(err)
	}
	if got := size(t, thumb); got.X >= got.Y {
		t.Fatalf("size = %v, want upright", got)
	}
}

func TestDamagedVideosOnlyFailTheWorker(t *testing.T) {
	good := clip(t, "h264.mp4")
	endless := bytes.Clone(good)
	binary.BigEndian.PutUint32(endless[bytes.Index(endless, []byte("moov"))-4:], 0xFFFFFFFF)
	for name, data := range map[string][]byte{
		"empty": {}, "text": []byte("not a video"), "truncated": good[:len(good)/2], "wrong length": endless,
		"matroska header only": {0x1A, 0x45, 0xDF, 0xA3}, "image": []byte("\x89PNG\r\n\x1a\n"),
	} {
		if _, err := videoThumb(t, data); err == nil {
			t.Errorf("%s gave a thumbnail", name)
		}
	}
	if _, err := generate(context.Background(), bytes.NewReader(good), true); err == nil {
		t.Error("a video without a file handle was accepted")
	}
}

func TestVideoHandleIsReadOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "video")
	writable, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer writable.Close()
	handle, err := readOnlyHandle(writable)
	if err != nil {
		t.Fatal(err)
	}
	shared := os.NewFile(uintptr(handle), "shared")
	defer shared.Close()
	if _, err := shared.WriteString("changed"); err == nil {
		t.Fatal("the worker's handle can write")
	}
}

func TestSupports(t *testing.T) {
	for _, test := range []struct {
		fileType string
		size     int64
		want     bool
	}{
		{"heic", 1 << 20, true}, {"heic", MaxSourceBytes + 1, false}, {"mov", 5 << 30, true},
		{"webm", 1, false}, {"exe", 1, false}, {"", 1, false},
	} {
		if got := Supports(test.fileType, test.size); got != test.want {
			t.Errorf("Supports(%q, %d) = %v", test.fileType, test.size, got)
		}
	}
}

func FuzzMP4Orientation(f *testing.F) {
	if data, err := os.ReadFile("testdata/h264.mp4"); err == nil {
		f.Add(data)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		mp4Orientation(bytes.NewReader(data), int64(len(data)), 1)
	})
}
