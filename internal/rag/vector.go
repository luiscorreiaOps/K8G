package rag

import (
	"encoding/binary"
	"errors"
	"math"
)

// MaxDimensions bounds an embedding vector. Common embedding models use
// 384 to 4096 dimensions.
const MaxDimensions = 8192

// Normalize returns v scaled to unit L2 length. It rejects empty, oversized,
// non-finite and all-zero vectors, none of which can be compared by cosine.
func Normalize(v []float32) ([]float32, error) {
	if len(v) == 0 || len(v) > MaxDimensions {
		return nil, errors.New("rag: vector dimensions out of range")
	}
	var sum float64
	for _, x := range v {
		f := float64(x)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, errors.New("rag: vector contains a non-finite value")
		}
		sum += f * f
	}
	if sum == 0 || math.IsInf(sum, 0) {
		return nil, errors.New("rag: vector has no usable magnitude")
	}
	norm := math.Sqrt(sum)
	out := make([]float32, len(v))
	for i, x := range v {
		out[i] = float32(float64(x) / norm)
	}
	return out, nil
}

// Dot returns the inner product of two equal-length vectors, which is the
// cosine similarity when both are normalized. Mismatched lengths return 0.
func Dot(a, b []float32) float64 {
	if len(a) != len(b) {
		return 0
	}
	var sum float64
	for i := range a {
		sum += float64(a[i]) * float64(b[i])
	}
	return sum
}

// EncodeVector stores v as little-endian float32 values.
func EncodeVector(v []float32) []byte {
	out := make([]byte, 4*len(v))
	for i, x := range v {
		binary.LittleEndian.PutUint32(out[4*i:], math.Float32bits(x))
	}
	return out
}

// DecodeVector parses a blob written by EncodeVector and checks that it has
// the expected dimensions and only finite values.
func DecodeVector(blob []byte, dimensions int) ([]float32, error) {
	if dimensions <= 0 || dimensions > MaxDimensions || len(blob) != 4*dimensions {
		return nil, errors.New("rag: stored vector has unexpected size")
	}
	out := make([]float32, dimensions)
	for i := range out {
		x := math.Float32frombits(binary.LittleEndian.Uint32(blob[4*i:]))
		if math.IsNaN(float64(x)) || math.IsInf(float64(x), 0) {
			return nil, errors.New("rag: stored vector contains a non-finite value")
		}
		out[i] = x
	}
	return out, nil
}
