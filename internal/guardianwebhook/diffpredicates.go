package guardianwebhook

import (
	"encoding/json"
	"reflect"

	admissionv1 "k8s.io/api/admission/v1"
)

// diffPredicates is the registry of checks Rule.DiffPredicates may name.
// Each compares an UPDATE's decoded old and new objects. They are purely
// structural (field equality) and never classify a change as broader or
// narrower, so a Rule can target one risky change without denying every
// other update and without reimplementing Kubernetes semantics.
var diffPredicates = map[string]func(oldObj, newObj map[string]interface{}) bool{
	// spec.replicas going from positive to 0. A missing or non-numeric
	// value on either side never fires.
	"scale-to-zero": func(oldObj, newObj map[string]interface{}) bool {
		oldReplicas, oldOK := nestedFloat(oldObj, "spec", "replicas")
		newReplicas, newOK := nestedFloat(newObj, "spec", "replicas")
		return oldOK && newOK && oldReplicas > 0 && newReplicas == 0
	},
	// Role/ClusterRole .rules or .aggregationRule, or
	// RoleBinding/ClusterRoleBinding .subjects or .roleRef, changed.
	// Every field is compared on both sides whether or not the old object
	// has it: subjects is omitted when empty, so a binding created without
	// subjects must still fire when an update adds them. Metadata-only
	// updates do not fire.
	"rbac-changed": func(oldObj, newObj map[string]interface{}) bool {
		for _, field := range []string{"rules", "aggregationRule", "subjects", "roleRef"} {
			if !reflect.DeepEqual(oldObj[field], newObj[field]) {
				return true
			}
		}
		return false
	},
	// NetworkPolicy .spec changed.
	"networkpolicy-changed": func(oldObj, newObj map[string]interface{}) bool {
		return !reflect.DeepEqual(oldObj["spec"], newObj["spec"])
	},
	// Secret .data or .stringData changed.
	"secret-data-changed": func(oldObj, newObj map[string]interface{}) bool {
		return !reflect.DeepEqual(oldObj["data"], newObj["data"]) || !reflect.DeepEqual(oldObj["stringData"], newObj["stringData"])
	},
	// PersistentVolumeClaim .spec.resources.requests.storage changed. The
	// raw values are compared, so a value of any JSON type, or one present
	// on only one side, fires.
	"pvc-storage-changed": func(oldObj, newObj map[string]interface{}) bool {
		oldSize, _ := nested(oldObj, "spec", "resources", "requests", "storage")
		newSize, _ := nested(newObj, "spec", "resources", "requests", "storage")
		return !reflect.DeepEqual(oldSize, newSize)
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

// matchesDiffPredicates reports whether req is an UPDATE with decodable
// old and new objects for which at least one of names fires. Empty names
// always match. A request without a decodable pair does not match, so the
// rule does not deny it.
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
