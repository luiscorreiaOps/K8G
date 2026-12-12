package guardianwebhook

import (
	"encoding/json"
	"reflect"

	admissionv1 "k8s.io/api/admission/v1"
)

// diffPredicates names every risky-change check a Rule.DiffPredicates entry
// may reference, each comparing the UPDATE request's old and new object
// (already decoded to a generic JSON tree) and reporting whether THAT
// specific sub-change happened -- deliberately narrow and purely
// structural (field-equality, never semantic classification of e.g.
// "broader" vs "narrower") so a Rule can target exactly the risky change
// in question (scale-to-zero, RBAC rule/binding edits, NetworkPolicy
// spec edits, Secret data edits, PVC capacity edits) without denying every
// other update to the same resource, and without the "quase certo é
// incorreto" risk of reimplementing semantics (e.g. NetworkPolicy
// direction, RBAC escalation vs narrowing) this project has already
// deliberately avoided elsewhere (e.g. CoreDNS Corefile parsing, the
// scheduler's own predicates, service mesh semantics).
var diffPredicates = map[string]func(oldObj, newObj map[string]interface{}) bool{
	// scale-to-zero: Deployment/StatefulSet/ReplicaSet spec.replicas going
	// from a positive number to exactly 0. A missing/non-numeric replicas
	// on either side never fires -- there is nothing to safely compare.
	"scale-to-zero": func(oldObj, newObj map[string]interface{}) bool {
		oldReplicas, oldOK := nestedFloat(oldObj, "spec", "replicas")
		newReplicas, newOK := nestedFloat(newObj, "spec", "replicas")
		return oldOK && newOK && oldReplicas > 0 && newReplicas == 0
	},
	// rbac-changed: Role/ClusterRole .rules, or RoleBinding/
	// ClusterRoleBinding .subjects/.roleRef, actually changed. Deliberately
	// does not try to classify the change as an escalation or a narrowing
	// -- just that the effective permission shape changed at all, so a
	// Rule can require review on ANY such edit while still letting
	// metadata-only updates (labels, annotations) through untouched.
	"rbac-changed": func(oldObj, newObj map[string]interface{}) bool {
		if _, ok := oldObj["rules"]; ok {
			return !reflect.DeepEqual(oldObj["rules"], newObj["rules"])
		}
		if _, ok := oldObj["subjects"]; ok {
			return !reflect.DeepEqual(oldObj["subjects"], newObj["subjects"]) || !reflect.DeepEqual(oldObj["roleRef"], newObj["roleRef"])
		}
		return false
	},
	// networkpolicy-changed: NetworkPolicy .spec (selector, ingress,
	// egress, policyTypes together) actually changed.
	"networkpolicy-changed": func(oldObj, newObj map[string]interface{}) bool {
		return !reflect.DeepEqual(oldObj["spec"], newObj["spec"])
	},
	// secret-data-changed: Secret .data or .stringData actually changed.
	"secret-data-changed": func(oldObj, newObj map[string]interface{}) bool {
		return !reflect.DeepEqual(oldObj["data"], newObj["data"]) || !reflect.DeepEqual(oldObj["stringData"], newObj["stringData"])
	},
	// pvc-storage-changed: PersistentVolumeClaim
	// .spec.resources.requests.storage actually changed (a resize).
	"pvc-storage-changed": func(oldObj, newObj map[string]interface{}) bool {
		oldSize, _ := nestedString(oldObj, "spec", "resources", "requests", "storage")
		newSize, _ := nestedString(newObj, "spec", "resources", "requests", "storage")
		return oldSize != newSize
	},
}

func nestedFloat(obj map[string]interface{}, path ...string) (float64, bool) {
	v, ok := nested(obj, path...)
	if !ok {
		return 0, false
	}
	f, ok := v.(float64)
	return f, ok
}

func nestedString(obj map[string]interface{}, path ...string) (string, bool) {
	v, ok := nested(obj, path...)
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

func nested(obj map[string]interface{}, path ...string) (interface{}, bool) {
	cur := interface{}(obj)
	for _, key := range path {
		m, ok := cur.(map[string]interface{})
		if !ok {
			return nil, false
		}
		cur, ok = m[key]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

// matchesDiffPredicates reports whether req carries a decodable UPDATE
// old/new object pair and at least one of names fires against it. A
// request with no old/new pair (CREATE, DELETE, CONNECT, or an UPDATE
// whose Object/OldObject this webhook cannot decode) never matches any
// DiffPredicates-bearing Rule -- there is no diff to evaluate, and this is
// a deny-on-match rule system, so "cannot evaluate" must fail toward NOT
// matching (allowing the request) rather than guessing.
func matchesDiffPredicates(names []string, req *admissionv1.AdmissionRequest) bool {
	if len(names) == 0 {
		return true
	}
	if req.Operation != admissionv1.Update || len(req.OldObject.Raw) == 0 || len(req.Object.Raw) == 0 {
		return false
	}
	var oldObj, newObj map[string]interface{}
	if err := json.Unmarshal(req.OldObject.Raw, &oldObj); err != nil {
		return false
	}
	if err := json.Unmarshal(req.Object.Raw, &newObj); err != nil {
		return false
	}
	for _, name := range names {
		if fn := diffPredicates[name]; fn != nil && fn(oldObj, newObj) {
			return true
		}
	}
	return false
}
