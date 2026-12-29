// Package thumbs makes thumbnails of untrusted images and videos. Decoding happens only in
// a separate, restricted worker process.
package thumbs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"image"
	"image/color"
	_ "image/gif"
	"image/jpeg"
	_ "image/png"
	"io"
	"os"
	"runtime/debug"
	"strconv"

	"github.com/gen2brain/h265/heic"
	"golang.org/x/image/draw"
	_ "golang.org/x/image/webp"
)

const (
	MaxSourceBytes = 20 << 20
	maxPixels      = 64_000_000
	thumbEdge      = 320
)

var errTooLarge = errors.New("image too large")

// RunWorker writes a JPEG thumbnail to out. It reads an image from in, or a video
// through the read-only handle that generate names in the environment.
func RunWorker(in io.Reader, out io.Writer) error {
	debug.SetMemoryLimit(workerMemory * 3 / 4) // collect garbage before the job limit ends the worker
	if handle := os.Getenv(videoHandleEnv); handle != "" {
		return videoWorker(handle, in, out)
	}
	data, err := io.ReadAll(io.LimitReader(in, MaxSourceBytes+1))
	if err != nil {
		return err
	}
	if len(data) > MaxSourceBytes {
		return errTooLarge
	}
	config, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return err
	}
	if config.Width < 1 || config.Height < 1 || config.Width > maxPixels/config.Height {
		return errTooLarge
	}
	var source image.Image
	if format == "heic" {
		source, err = decodeHEIC(data, maxPixels)
	} else {
		source, _, err = image.Decode(bytes.NewReader(data))
	}
	if err != nil {
		return err
	}
	orientation := 1
	if format == "jpeg" { // shortcut: EXIF rotation is read from JPEG only, add WebP and PNG if photos show up sideways
		orientation = jpegOrientation(data)
	}
	return writeThumb(out, source, orientation)
}

// decodeHEIC sets its own limit, because the size in a HEIC header need not be
// the size that gets decoded.
func decodeHEIC(data []byte, limit int) (image.Image, error) {
	return heic.Decode(bytes.NewReader(data), heic.Options{AutoRotate: true, FrameSizeLimit: limit, Threads: 1})
}

func videoWorker(handle string, in io.Reader, out io.Writer) error {
	// The end of input says this process is inside its job.
	if _, err := io.Copy(io.Discard, in); err != nil {
		return err
	}
	number, err := strconv.ParseUint(handle, 10, 64)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(number), "video")
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	frame, orientation, err := videoFrame(file, info.Size())
	if err != nil {
		return err
	}
	return writeThumb(out, frame, orientation)
}

func writeThumb(out io.Writer, source image.Image, orientation int) error {
	return jpeg.Encode(out, orient(shrink(source), orientation), &jpeg.Options{Quality: 80})
}

func shrink(source image.Image) *image.RGBA {
	bounds := source.Bounds()
	width, height := bounds.Dx(), bounds.Dy()
	if longest := max(width, height); longest > thumbEdge {
		width, height = max(1, width*thumbEdge/longest), max(1, height*thumbEdge/longest)
	}
	target := image.NewRGBA(image.Rect(0, 0, width, height))
	draw.Draw(target, target.Bounds(), image.NewUniform(color.White), image.Point{}, draw.Src)
	draw.BiLinear.Scale(target, target.Bounds(), source, bounds, draw.Over, nil)
	return target
}

// orient applies an EXIF orientation from 1 to 8.
func orient(source *image.RGBA, orientation int) *image.RGBA {
	if orientation < 2 || orientation > 8 {
		return source
	}
	width, height := source.Bounds().Dx(), source.Bounds().Dy()
	target := image.NewRGBA(image.Rect(0, 0, width, height))
	if orientation >= 5 {
		target = image.NewRGBA(image.Rect(0, 0, height, width))
	}
	for y := range height {
		for x := range width {
			right, bottom := width-1-x, height-1-y
			var tx, ty int
			switch orientation {
			case 2:
				tx, ty = right, y
			case 3:
				tx, ty = right, bottom
			case 4:
				tx, ty = x, bottom
			case 5:
				tx, ty = y, x
			case 6:
				tx, ty = bottom, x
			case 7:
				tx, ty = bottom, right
			case 8:
				tx, ty = y, right
			}
			target.SetRGBA(tx, ty, source.RGBAAt(x, y))
		}
	}
	return target
}

// jpegOrientation finds the EXIF orientation tag; 1 means upright or unknown.
func jpegOrientation(data []byte) int {
	for position := 2; position+4 <= len(data) && data[position] == 0xFF; {
		marker, length := data[position+1], int(binary.BigEndian.Uint16(data[position+2:]))
		if marker == 0xDA || length < 2 || position+2+length > len(data) {
			return 1
		}
		segment := data[position+4 : position+2+length]
		if marker == 0xE1 && bytes.HasPrefix(segment, []byte("Exif\x00\x00")) {
			return tiffOrientation(segment[6:])
		}
		position += 2 + length
	}
	return 1
}

func tiffOrientation(tiff []byte) int {
	if len(tiff) < 8 {
		return 1
	}
	var order binary.ByteOrder = binary.LittleEndian
	if tiff[0] == 'M' {
		order = binary.BigEndian
	}
	offset := uint64(order.Uint32(tiff[4:]))
	if offset+2 > uint64(len(tiff)) {
		return 1
	}
	entries := tiff[offset+2:]
	for count := order.Uint16(tiff[offset:]); count > 0 && len(entries) >= 12; count-- {
		if order.Uint16(entries) == 0x0112 {
			return int(order.Uint16(entries[8:]))
		}
		entries = entries[12:]
	}
	return 1
}
