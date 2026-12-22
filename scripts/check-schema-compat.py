#!/usr/bin/env python3
"""Compare schemas/ with the latest release tag and fail on breaking changes.

Implements the enforcement of docs/adr/0002-schema-stability.md (item 3): a
property removed or renamed, a type narrowed, an optional property made
required, an enum value removed, tightened validation or a removed schema is
breaking unless the schema's version identity ($id, schemaVersion or version
const) changed. An enum whose description contains "open enum" may lose
values. Pattern changes are always reported: a wider regex cannot be proven.
"""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_DIR = 'schemas'
UPPER_BOUNDS = ('maxLength', 'maxItems', 'maxProperties', 'maximum', 'exclusiveMaximum', 'maxContains')
LOWER_BOUNDS = ('minLength', 'minItems', 'minProperties', 'minimum', 'exclusiveMinimum', 'minContains')
# Assertions K8G schemas do not use yet; any change to them needs a review.
OTHER_ASSERTIONS = ('multipleOf', 'contains', 'propertyNames', 'dependentRequired', 'dependentSchemas',
                    'unevaluatedProperties', 'unevaluatedItems')
OPEN_ENUM = re.compile(r'\bopen enum\b', re.IGNORECASE)
JSON_TYPES = {
    'string': lambda v: isinstance(v, str),
    'integer': lambda v: isinstance(v, int) and not isinstance(v, bool) or isinstance(v, float) and v.is_integer(),
    'number': lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    'boolean': lambda v: isinstance(v, bool),
    'null': lambda v: v is None,
    'object': lambda v: isinstance(v, dict),
    'array': lambda v: isinstance(v, list),
}
VERSION_TOKEN = r'v\d+(?:(?:alpha|beta)\d+)?'


def pointer(base, *parts):
    return base + ''.join('/' + str(p).replace('~', '~0').replace('/', '~1') for p in parts)


def lookup(root, fragment):
    node = root
    for raw in fragment.split('/')[1:]:
        part = raw.replace('~1', '/').replace('~0', '~')
        if isinstance(node, dict) and part in node:
            node = node[part]
        elif isinstance(node, list) and part.isdigit() and int(part) < len(node):
            node = node[int(part)]
        else:
            return None
    return node


def types(node):
    t = node.get('type')
    if t is None:
        return None
    return {t} if isinstance(t, str) else set(t)


def closed_values(node):
    if 'const' in node:
        return [node['const']]
    return node.get('enum')


def accepts(schema, value):
    """Check value against the scalar assertions of schema; enum and const are compared separately."""
    kinds = types(schema)
    if kinds is not None and not any(JSON_TYPES[k](value) for k in kinds if k in JSON_TYPES):
        return False
    if isinstance(value, str):
        try:
            if 'pattern' in schema and not re.search(schema['pattern'], value):
                return False
        except re.error:
            return False
        if len(value) < schema.get('minLength', 0) or len(value) > schema.get('maxLength', len(value)):
            return False
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if value < schema.get('minimum', value) or value > schema.get('maximum', value):
            return False
        if 'exclusiveMinimum' in schema and value <= schema['exclusiveMinimum']:
            return False
        if 'exclusiveMaximum' in schema and value >= schema['exclusiveMaximum']:
            return False
    return True


def is_open_enum(*nodes):
    return any(isinstance(n, dict) and OPEN_ENUM.search(str(n.get('description', ''))) for n in nodes)


class Comparer:
    def __init__(self, old_root, new_root):
        self.old_root, self.new_root = old_root, new_root
        self.problems = []
        self.followed = set()

    def report(self, ptr, message):
        self.problems.append((ptr or '/', message))

    def resolve(self, root, node):
        seen = set()
        while isinstance(node, dict) and isinstance(node.get('$ref'), str):
            ref = node['$ref']
            if not ref.startswith('#') or ref in seen:
                break
            seen.add(ref)
            target = lookup(root, ref[1:])
            if target is None:
                break
            siblings = {k: v for k, v in node.items() if k != '$ref'}
            node = {**siblings, **target} if isinstance(target, dict) else target
        return node

    def run(self):
        self.node(self.old_root, self.new_root, '')
        for key in ('$defs', 'definitions'):
            old_defs, new_defs = self.old_root.get(key, {}), self.new_root.get(key, {})
            for name in old_defs:
                if name in new_defs:
                    self.node(old_defs[name], new_defs[name], pointer('', key, name))
        return self.problems

    def node(self, old, new, ptr):
        if old == new:
            return
        old_ref = old.get('$ref') if isinstance(old, dict) else None
        new_ref = new.get('$ref') if isinstance(new, dict) else None
        if old_ref and old_ref == new_ref and old_ref.startswith('#/') and len(old) == len(new) == 1:
            return  # the shared definition is compared at its own pointer
        if old_ref or new_ref:
            key = (old_ref, new_ref, ptr)
            if key in self.followed:
                return
            self.followed.add(key)
            old, new = self.resolve(self.old_root, old), self.resolve(self.new_root, new)
        if old is False or new is True:
            return
        if new is False:
            self.report(ptr, 'schema now rejects every value')
            return
        old = {} if old is True else old
        if not isinstance(old, dict) or not isinstance(new, dict):
            return
        self.values(old, new, ptr)
        old_set = closed_values(old)
        if old_set is not None:
            rejected = [v for v in old_set if not accepts(new, v)]
            if rejected:
                self.report(ptr, f'previously allowed value now rejected: {", ".join(json.dumps(v) for v in rejected)}')
            return
        self.type(old, new, ptr)
        self.assertions(old, new, ptr)
        self.bounds(old, new, ptr)
        self.objects(old, new, ptr)
        self.arrays(old, new, ptr)
        self.combinators(old, new, ptr)
        for key in OTHER_ASSERTIONS:
            if key in new and new.get(key) != old.get(key):
                self.report(pointer(ptr, key), f'{key} added or changed')

    def type(self, old, new, ptr):
        old_types, new_types = types(old), types(new)
        if new_types is None:
            return
        if old_types is None:
            self.report(ptr, f'type constraint added: {sorted(new_types)}')
            return
        lost = {t for t in old_types if t not in new_types and not (t == 'integer' and 'number' in new_types)}
        if lost:
            self.report(ptr, f'type changed from {sorted(old_types)} to {sorted(new_types)}')

    def values(self, old, new, ptr):
        old_set, new_set = closed_values(old), closed_values(new)
        if new_set is None:
            return
        if old_set is None:
            self.report(ptr, 'const added' if 'const' in new else 'enum added')
            return
        removed = [v for v in old_set if v not in new_set]
        if not removed or is_open_enum(old, new):
            return
        if 'const' in old and 'const' in new:
            self.report(ptr, f'const changed from {json.dumps(old["const"])} to {json.dumps(new["const"])}')
        else:
            self.report(ptr, f'enum value removed: {", ".join(json.dumps(v) for v in removed)}')

    def assertions(self, old, new, ptr):
        if 'pattern' in new and new['pattern'] != old.get('pattern'):
            if 'pattern' in old:
                self.report(ptr, f'pattern changed from {old["pattern"]!r} to {new["pattern"]!r} (a wider pattern cannot be proven)')
            else:
                self.report(ptr, f'pattern added: {new["pattern"]!r}')
        if 'format' in new and new['format'] != old.get('format'):
            self.report(ptr, f'format added or changed: {new["format"]}')
        if new.get('uniqueItems') is True and old.get('uniqueItems') is not True:
            self.report(ptr, 'uniqueItems added')

    def bounds(self, old, new, ptr):
        for key in UPPER_BOUNDS:
            if key in new and (key not in old or new[key] < old[key]):
                self.report(ptr, f'{key} tightened from {old.get(key, "unset")} to {new[key]}')
        for key in LOWER_BOUNDS:
            if key in new and (key not in old or new[key] > old[key]):
                self.report(ptr, f'{key} tightened from {old.get(key, "unset")} to {new[key]}')

    def objects(self, old, new, ptr):
        old_props, new_props = old.get('properties', {}), new.get('properties', {})
        added = [name for name in new_props if name not in old_props]
        for name, schema in old_props.items():
            if name in new_props:
                self.node(schema, new_props[name], pointer(ptr, 'properties', name))
                continue
            twins = [a for a in added if new_props[a] == schema]
            hint = f' (renamed to {twins[0]}?)' if twins else ''
            self.report(pointer(ptr, 'properties', name), 'property removed' + hint)
        old_required, new_required = set(old.get('required', [])), set(new.get('required', []))
        for name in sorted(new_required - old_required):
            kind = 'optional property made required' if name in old_props else 'new required property'
            self.report(pointer(ptr, 'properties', name), kind)
        old_extra = old.get('additionalProperties', True)
        new_extra = new.get('additionalProperties', True)
        old_patterns, new_patterns = old.get('patternProperties', {}), new.get('patternProperties', {})
        for pattern in old_patterns.keys() | new_patterns.keys():
            self.node(old_patterns.get(pattern, old_extra), new_patterns.get(pattern, new_extra),
                      pointer(ptr, 'patternProperties', pattern))
        if new_extra is False and old_extra is not False:
            self.report(pointer(ptr, 'additionalProperties'), 'additionalProperties tightened to false')
        elif new_extra is not False:
            self.node(old_extra, new_extra, pointer(ptr, 'additionalProperties'))

    def arrays(self, old, new, ptr):
        old_prefix, new_prefix = old.get('prefixItems', []), new.get('prefixItems', [])
        old_items, new_items = old.get('items', True), new.get('items', True)
        for i in range(max(len(old_prefix), len(new_prefix))):
            self.node(old_prefix[i] if i < len(old_prefix) else old_items,
                      new_prefix[i] if i < len(new_prefix) else new_items,
                      pointer(ptr, 'prefixItems', i))
        if 'items' in old or 'items' in new:
            self.node(old_items, new_items, pointer(ptr, 'items'))

    def combinators(self, old, new, ptr):
        self.all_of(old, new, ptr)
        for key in ('anyOf', 'oneOf'):
            if key not in old and key not in new:
                continue
            remaining = list(new.get(key, []))
            unmatched = []
            for branch in old.get(key, []):
                if branch in remaining:
                    remaining.remove(branch)
                else:
                    unmatched.append(branch)
            for i, branch in enumerate(unmatched):
                if not new.get(key):
                    continue  # the combinator was dropped, which only loosens
                if i < len(remaining):
                    self.node(branch, remaining[i], pointer(ptr, key, new[key].index(remaining[i])))
                else:
                    self.report(pointer(ptr, key), f'{key} alternative removed')
            if key in new and key not in old:
                self.report(pointer(ptr, key), f'{key} added')
        if 'not' in new and new['not'] != old.get('not'):
            self.report(pointer(ptr, 'not'), 'not added or changed')
        if 'if' in new or 'if' in old:
            if new.get('if') != old.get('if'):
                self.report(pointer(ptr, 'if'), 'conditional changed')
            else:
                for key in ('then', 'else'):
                    self.node(old.get(key, True), new.get(key, True), pointer(ptr, key))

    def all_of(self, old, new, ptr):
        old_entries, new_entries = list(old.get('allOf', [])), new.get('allOf', [])
        leftover = []
        for index, entry in enumerate(new_entries):
            if entry in old_entries:
                old_entries.remove(entry)
                continue
            match = next((o for o in old_entries if isinstance(o, dict) and isinstance(entry, dict)
                          and 'if' in entry and o.get('if') == entry['if']), None)
            if match is not None:
                old_entries.remove(match)
                self.node(match, entry, pointer(ptr, 'allOf', index))
            else:
                leftover.append((index, entry))
        for index, entry in leftover:
            if old_entries:
                self.node(old_entries.pop(0), entry, pointer(ptr, 'allOf', index))
            elif not self.unreachable_before(old, entry):
                self.report(pointer(ptr, 'allOf', index), 'new allOf constraint')

    def unreachable_before(self, old, entry):
        """A new if/then whose if selects a required value the old schema rejected is additive."""
        if not isinstance(entry, dict) or not isinstance(entry.get('if'), dict):
            return False
        condition = entry['if']
        for name, rule in condition.get('properties', {}).items():
            if not isinstance(rule, dict):
                continue
            if name not in old.get('required', []) and name not in condition.get('required', []):
                continue
            values = [rule['const']] if 'const' in rule else rule.get('enum')
            prop = self.resolve(self.old_root, old.get('properties', {}).get(name))
            if not values or not isinstance(prop, dict):
                continue
            allowed = [prop['const']] if 'const' in prop else prop.get('enum')
            if allowed is not None and not any(v in allowed for v in values):
                return True
        return False


def breaking_changes(old, new):
    return Comparer(old, new).run()


def version_identity(schema):
    marks = {}
    if isinstance(schema.get('$id'), str):
        m = re.search(r'\.(' + VERSION_TOKEN + r')\.json$', schema['$id'])
        if m:
            marks['$id'] = m.group(1)
    for key in ('schemaVersion', 'version'):
        rule = schema.get('properties', {}).get(key)
        if isinstance(rule, dict) and isinstance(rule.get('const'), str):
            m = re.search(r'(' + VERSION_TOKEN + r')$', rule['const'])
            if m:
                marks[key] = m.group(1)
    return marks


def version_change(old, new):
    """Return 'old -> new' when a version marker present in both schemas changed."""
    old_marks, new_marks = version_identity(old), version_identity(new)
    for key in old_marks:
        if key in new_marks and old_marks[key] != new_marks[key]:
            return f'{key} {old_marks[key]} -> {new_marks[key]}'
    return None


def family(name):
    return name.split('.v', 1)[0]


def compare_sets(base, head):
    """Compare {path: schema} maps; return [(path, problems, allowed_reason)]."""
    results = []
    for path in sorted(base):
        if path not in head:
            successors = [p for p in head if family(p) == family(path) and p not in base]
            if successors:
                results.append((path, [('/', 'schema removed')], f'superseded by {", ".join(sorted(successors))}'))
            else:
                results.append((path, [('/', 'schema removed')], None))
            continue
        problems = breaking_changes(base[path], head[path])
        results.append((path, problems, version_change(base[path], head[path]) if problems else None))
    return results


def git(repo, *args):
    return subprocess.run(['git', '-C', str(repo), *args], capture_output=True, text=True)


def latest_tag(repo):
    out = git(repo, 'describe', '--tags', '--abbrev=0', '--match', 'v*', 'HEAD')
    return out.stdout.strip() if out.returncode == 0 else None


def load_base(repo, commit):
    listing = git(repo, 'ls-tree', '--name-only', commit, f'{SCHEMA_DIR}/')
    if listing.returncode != 0:
        raise SystemExit(f'git ls-tree failed: {listing.stderr.strip()}')
    schemas = {}
    for path in listing.stdout.splitlines():
        if path.endswith('.json'):
            shown = git(repo, 'show', f'{commit}:{path}')
            if shown.returncode != 0:
                raise SystemExit(f'git show {path} failed: {shown.stderr.strip()}')
            schemas[path] = json.loads(shown.stdout)
    return schemas


def load_head(repo):
    return {f'{SCHEMA_DIR}/{p.name}': json.loads(p.read_text()) for p in sorted((Path(repo) / SCHEMA_DIR).glob('*.json'))}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--base', help='git ref to compare with (default: latest v* tag reachable from HEAD)')
    parser.add_argument('--repo', default=str(ROOT), help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    base = args.base or latest_tag(args.repo)
    if base is None:
        hint = ''
        if git(args.repo, 'rev-parse', '--is-shallow-repository').stdout.strip() == 'true':
            hint = ' The clone is shallow; fetch history and tags (fetch-depth: 0) to compare.'
        print(f'NOTICE: no v* release tag reachable from HEAD; schema compatibility not checked.{hint}')
        return 0
    if base.startswith('-'):
        raise SystemExit(f'invalid base ref: {base}')
    resolved = git(args.repo, 'rev-parse', '--verify', '--quiet', f'{base}^{{commit}}')
    if resolved.returncode != 0:
        raise SystemExit(f'unknown base ref: {base}')
    commit = resolved.stdout.strip()
    head = load_head(args.repo)
    results = compare_sets(load_base(args.repo, commit), head)
    failed = 0
    for path, problems, allowed in results:
        if not problems:
            continue
        verdict = f'allowed, {allowed}' if allowed else 'BREAKING'
        print(f'{path}: {len(problems)} breaking change(s), {verdict}')
        for ptr, message in problems:
            print(f'  {ptr}: {message}')
        failed += allowed is None
    added = sorted(set(head) - {path for path, _, _ in results})
    for path in added:
        print(f'{path}: new schema')
    if failed:
        print(f'FAIL: {failed} schema(s) changed incompatibly since {base} without a major version change '
              '(docs/adr/0002-schema-stability.md)')
        return 1
    print(f'PASS: {len(results)} schema(s) compatible with {base} ({commit[:12]})')
    return 0


if __name__ == '__main__':
    sys.exit(main())
