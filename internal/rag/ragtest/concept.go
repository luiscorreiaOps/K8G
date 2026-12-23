// Package ragtest provides a deterministic stand-in for an embedding model
// so retrieval tests and evaluations run without a model server.
package ragtest

import (
	"hash/fnv"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/rag"
)

// concepts map token prefixes in English and Portuguese to one shared
// dimension each, which is the property a multilingual embedding model
// contributes to hybrid retrieval and term matching lacks.
var concepts = [][]string{
	{"memory", "memoria", "oom", "ram", "heap", "137"},
	{"restart", "reinici", "crash", "parar", "repeated"},
	{"image", "imagem", "pull", "baixar", "registr"},
	{"schedul", "pending", "insufficient", "taint", "affinity", "capacity", "agend"},
	{"storage", "volume", "persistent", "pvc", "claim", "bound", "vincul", "provisioner"},
	{"dns", "coredns", "resolu", "lookup", "nome", "ndots"},
	{"autoscal", "hpa", "replica", "scal", "escal", "load", "carga"},
	{"node", "kubelet", "notready", "indisponi", "unavailable", "drain"},
	{"cert", "tls", "expir", "venc", "renew", "renova", "issuer"},
	{"readiness", "probe", "ready", "endpoint", "sonda"},
	{"network", "traffic", "trafego", "bloque", "block", "egress", "connection", "conex"},
}

const hashBuckets = 16

// Dimensions is the length of every vector ConceptEmbed returns.
const Dimensions = 11 + hashBuckets

// ConceptEmbed returns a normalized vector: one unit per concept token and
// a small hashed weight for every other token.
func ConceptEmbed(text string) []float32 {
	v := make([]float32, Dimensions)
	for _, token := range rag.Tokenize(text) {
		matched := false
		for i, prefixes := range concepts {
			for _, p := range prefixes {
				if strings.HasPrefix(token, p) {
					v[i]++
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if !matched {
			h := fnv.New32a()
			_, _ = h.Write([]byte(token))
			v[len(concepts)+int(h.Sum32()%hashBuckets)] += 0.3
		}
	}
	normalized, err := rag.Normalize(v)
	if err != nil {
		v[len(concepts)] = 1
		return v
	}
	return normalized
}
