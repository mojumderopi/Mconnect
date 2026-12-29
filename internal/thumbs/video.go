package thumbs

import (
	"encoding/binary"
	"errors"
	"image"
	"io"
	"time"

	"github.com/gen2brain/demux/mkv"
	"github.com/gen2brain/demux/mp4"
	"github.com/gen2brain/h264/avc"
	"github.com/gen2brain/h265/hevc"
)

var errNoVideo = errors.New("no usable video track")

// samples is a video track of either container.
type samples interface {
	Len() int
	SampleTime(i int) (time.Duration, bool)
	SampleData(i int, buf []byte) (data, config []byte, err error)
}

// videoFrame decodes one key frame of an H.264 or HEVC video and returns the
// orientation it should be shown in.
func videoFrame(file io.ReaderAt, size int64) (*image.RGBA, int, error) {
	var magic [4]byte
	if _, err := file.ReadAt(magic[:], 0); err != nil {
		return nil, 0, err
	}
	if binary.BigEndian.Uint32(magic[:]) == 0x1A45DFA3 {
		movie, err := mkv.Open(file, size)
		if err != nil {
			return nil, 0, err
		}
		track := movie.Video()
		if track == nil {
			return nil, 0, errNoVideo
		}
		frame, err := decodeFrame(track, track.Codec)
		return frame, 1, err
	}
	movie, err := mp4.Open(file, size)
	if err != nil {
		return nil, 0, err
	}
	track := movie.Video()
	if track == nil {
		return nil, 0, errNoVideo
	}
	frame, err := decodeFrame(track, track.Codec)
	return frame, mp4Orientation(file, size, track.ID), err
}

func decodeFrame(track samples, codec string) (*image.RGBA, error) {
	if track.Len() == 0 {
		return nil, errNoVideo
	}
	switch codec {
	case "avc1", "avc3", "V_MPEG4/ISO/AVC":
		return avcFrame(track)
	case "hvc1", "hev1", "V_MPEGH/ISO/HEVC":
		return hevcFrame(track)
	}
	return nil, errNoVideo
}

func avcFrame(track samples) (*image.RGBA, error) {
	video, err := avc.NewVideo(track)
	if err != nil {
		return nil, err
	}
	video.Decoder.SizeLimit = maxPixels
	video.Decoder.Threads = 1
	if err := video.Seek(posterTime(track)); err != nil {
		return nil, err
	}
	picture, _, err := video.Next()
	if err != nil {
		return nil, err
	}
	if picture.CropW < 1 || picture.CropH < 1 {
		return nil, errNoVideo
	}
	frame := image.NewRGBA(image.Rect(0, 0, picture.CropW, picture.CropH))
	picture.ToRGBA(frame)
	return frame, nil
}

func hevcFrame(track samples) (*image.RGBA, error) {
	video, err := hevc.NewVideo(track)
	if err != nil {
		return nil, err
	}
	video.Decoder.FrameSizeLimit(maxPixels)
	video.Decoder.FrameThreads(1)
	if err := video.Seek(posterTime(track)); err != nil {
		return nil, err
	}
	picture, _, err := video.Next()
	if err != nil {
		return nil, err
	}
	return hevcImage(picture)
}

// posterTime picks the last key frame in the first tenth of the video: many
// start with a black frame, and a key frame needs no others to decode.
func posterTime(track samples) time.Duration {
	end, _ := track.SampleTime(track.Len() - 1)
	var chosen time.Duration
	for i := range track.Len() {
		if at, key := track.SampleTime(i); key && at <= end/10 && at > chosen {
			chosen = at
		}
	}
	return chosen
}

// hevcImage converts a decoded picture to RGB.
// shortcut: HDR video is not tone mapped, add it if those thumbnails look too flat
func hevcImage(p *hevc.Picture) (*image.RGBA, error) {
	if p.CropW < 1 || p.CropH < 1 || p.CropX < 0 || p.CropY < 0 ||
		p.CropX+p.CropW > p.Width || p.CropY+p.CropH > p.Height || p.BitDepth < 8 {
		return nil, errNoVideo
	}
	plane := func(small []uint8, wide []uint16, index, depth int) float32 {
		if wide != nil {
			return float32(wide[index]) / float32(int(1)<<(depth-8))
		}
		return float32(small[index])
	}
	red, blue := float32(0.2126), float32(0.0722) // BT.709
	switch p.ColorMatrix {
	case 5, 6:
		red, blue = 0.299, 0.114
	case 9, 10:
		red, blue = 0.2627, 0.0593
	}
	black, lumaScale, chromaScale := float32(16), float32(255.0/219), float32(255.0/224)
	if p.FullRange {
		black, lumaScale, chromaScale = 0, 1, 1
	}
	frame := image.NewRGBA(image.Rect(0, 0, p.CropW, p.CropH))
	for y := range p.CropH {
		for x := range p.CropW {
			sourceX, sourceY := p.CropX+x, p.CropY+y
			luma := (plane(p.Y, p.Y16, sourceY*p.StrideY+sourceX, p.BitDepth) - black) * lumaScale
			var cb, cr float32
			if p.WidthC > 0 && p.HeightC > 0 {
				index := sourceY*p.HeightC/p.Height*p.StrideC + sourceX*p.WidthC/p.Width
				cb = (plane(p.Cb, p.Cb16, index, p.BitDepthC) - 128) * chromaScale
				cr = (plane(p.Cr, p.Cr16, index, p.BitDepthC) - 128) * chromaScale
			}
			r := luma + 2*(1-red)*cr
			b := luma + 2*(1-blue)*cb
			g := (luma - red*r - blue*b) / (1 - red - blue)
			pixel := frame.Pix[y*frame.Stride+x*4:]
			pixel[0], pixel[1], pixel[2], pixel[3] = toByte(r), toByte(g), toByte(b), 255
		}
	}
	return frame, nil
}

func toByte(value float32) uint8 { return uint8(min(255, max(0, value+0.5))) }

// mp4Orientation reads how a phone was held from the track header, as an EXIF
// orientation. The container library does not report it.
func mp4Orientation(file io.ReaderAt, size int64, trackID uint32) int {
	orientation := 1
	boxes(file, 0, size, "moov", func(start, end int64) {
		boxes(file, start, end, "trak", func(start, end int64) {
			boxes(file, start, end, "tkhd", func(start, end int64) {
				var header [88]byte
				n, _ := file.ReadAt(header[:min(int64(len(header)), end-start)], start)
				id, matrix := 12, 40
				if header[0] == 1 {
					id, matrix = 20, 52
				}
				if n < matrix+20 || binary.BigEndian.Uint32(header[id:]) != trackID {
					return
				}
				value := func(offset int) int32 { return int32(binary.BigEndian.Uint32(header[matrix+offset:])) }
				switch a, b, c, d := value(0), value(4), value(12), value(16); {
				case a == 0 && d == 0 && b > 0 && c < 0:
					orientation = 6
				case a < 0 && d < 0 && b == 0 && c == 0:
					orientation = 3
				case a == 0 && d == 0 && b < 0 && c > 0:
					orientation = 8
				}
			})
		})
	})
	return orientation
}

// boxes calls visit with the content range of every box of one kind.
func boxes(file io.ReaderAt, start, end int64, kind string, visit func(start, end int64)) {
	for end-start >= 8 {
		var header [16]byte
		if _, err := file.ReadAt(header[:8], start); err != nil {
			return
		}
		length, content := int64(binary.BigEndian.Uint32(header[:])), int64(8)
		switch length {
		case 0:
			length = end - start
		case 1:
			if _, err := file.ReadAt(header[8:], start+8); err != nil {
				return
			}
			length, content = int64(binary.BigEndian.Uint64(header[8:])), 16
		}
		if length < content || length > end-start {
			return
		}
		if string(header[4:8]) == kind {
			visit(start+content, start+length)
		}
		start += length
	}
}
