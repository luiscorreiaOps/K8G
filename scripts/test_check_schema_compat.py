import contextlib
import copy
import importlib.util
import io
import json
import os
import pathlib
import subprocess
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('compat', pathlib.Path(__file__).with_name('check-schema-compat.py'))
compat = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compat)

BASE = {
    '$schema': 'https://json-schema.org/draft/2020-12/schema',
    '$id': 'https://k8g.io/schemas/sample.v1.json',
    'type': 'object',
    'additionalProperties': False,
    'required': ['schemaVersion', 'name'],
    'properties': {
        'schemaVersion': {'const': 'k8g.io/v1'},
        'name': {'type': 'string', 'minLength': 1, 'maxLength': 63, 'pattern': '^[a-z]+$'},
        'count': {'type': 'integer', 'minimum': 0, 'maximum': 10},
        'status': {'type': 'string', 'enum': ['ok', 'degraded', 'failed']},
        'trigger': {'type': 'string', 'enum': ['pod.pending', 'pod.oom-killed'],
                    'description': 'Runbook trigger. Open enum: consumers must accept unknown values.'},
        'tags': {'type': 'array', 'items': {'type': 'string'}, 'maxItems': 5},
        'labels': {'type': 'object', 'additionalProperties': {'type': 'string'}},
        'ref': {'$ref': '#/$defs/Ref'},
    },
    '$defs': {
        'Ref': {
            'type': 'object',
            'additionalProperties': False,
            'required': ['kind'],
            'properties': {'kind': {'type': 'string'}, 'uid': {'type': 'string'}},
        },
    },
}


def changed(mutate):
    schema = copy.deepcopy(BASE)
    mutate(schema)
    return schema


def messages(new, old=BASE):
    return [f'{ptr}: {msg}' for ptr, msg in compat.breaking_changes(old, new)]


class AdditiveChangeTests(unittest.TestCase):
    def test_identical(self):
        self.assertEqual(messages(copy.deepcopy(BASE)), [])

    def test_additive_changes_allowed(self):
        def mutate(s):
            p = s['properties']
            p['newOptional'] = {'type': 'string'}
            p['status']['enum'].append('unknown')
            p['name']['maxLength'] = 253
            p['name']['minLength'] = 0
            p['count']['maximum'] = 100
            p['count']['type'] = 'number'
            p['tags']['maxItems'] = 50
            p['labels'] = {'type': 'object'}
            s['$defs']['Ref']['properties']['apiVersion'] = {'type': 'string'}
            s['$defs']['Ref']['required'] = []
            del p['name']['pattern']
            p['schemaVersion']['description'] = 'Contract version.'
        self.assertEqual(messages(changed(mutate)), [])

    def test_open_enum_may_lose_values(self):
        self.assertEqual(messages(changed(lambda s: s['properties']['trigger']['enum'].pop())), [])

    def test_new_conditional_for_previously_invalid_value_is_additive(self):
        def mutate(s):
            s['required'].append('status')
            s['properties']['status']['enum'].append('paused')
            s['allOf'] = [{'if': {'properties': {'status': {'const': 'paused'}}}, 'then': {'required': ['count']}}]
        old = changed(lambda s: s['required'].append('status'))
        self.assertEqual(messages(changed(mutate), old), [])


class BreakingChangeTests(unittest.TestCase):
    def assertBreaks(self, mutate, expected):
        found = messages(changed(mutate))
        self.assertTrue(any(expected in m for m in found), f'{expected!r} not in {found}')

    def test_property_removed(self):
        self.assertBreaks(lambda s: s['properties'].pop('count'), '/properties/count: property removed')

    def test_property_renamed(self):
        def mutate(s):
            s['properties']['total'] = s['properties'].pop('count')
        self.assertBreaks(mutate, '/properties/count: property removed (renamed to total?)')

    def test_type_changed(self):
        self.assertBreaks(lambda s: s['properties']['name'].update(type='integer'),
                          "/properties/name: type changed from ['string'] to ['integer']")

    def test_number_narrowed_to_integer(self):
        old = changed(lambda s: s['properties']['count'].update(type='number'))
        self.assertIn("/properties/count: type changed from ['number'] to ['integer']", messages(BASE, old))

    def test_optional_made_required(self):
        self.assertBreaks(lambda s: s['required'].append('count'), '/properties/count: optional property made required')

    def test_new_required_property(self):
        def mutate(s):
            s['properties']['owner'] = {'type': 'string'}
            s['required'].append('owner')
        self.assertBreaks(mutate, '/properties/owner: new required property')

    def test_enum_value_removed(self):
        self.assertBreaks(lambda s: s['properties']['status']['enum'].remove('degraded'),
                          '/properties/status: enum value removed: "degraded"')

    def test_enum_added(self):
        self.assertBreaks(lambda s: s['properties']['name'].update(enum=['a']), '/properties/name: enum added')

    def test_upper_bounds_tightened(self):
        self.assertBreaks(lambda s: s['properties']['name'].update(maxLength=10), 'maxLength tightened from 63 to 10')
        self.assertBreaks(lambda s: s['properties']['tags'].update(maxItems=2), 'maxItems tightened from 5 to 2')
        self.assertBreaks(lambda s: s['properties']['count'].update(maximum=5), 'maximum tightened from 10 to 5')
        self.assertBreaks(lambda s: s['properties']['tags'].update(minItems=1), 'minItems tightened from unset to 1')

    def test_lower_bounds_tightened(self):
        self.assertBreaks(lambda s: s['properties']['name'].update(minLength=3), 'minLength tightened from 1 to 3')
        self.assertBreaks(lambda s: s['properties']['count'].update(minimum=1), 'minimum tightened from 0 to 1')

    def test_pattern_added_or_changed(self):
        self.assertBreaks(lambda s: s['properties']['tags']['items'].update(pattern='^x'),
                          "/properties/tags/items: pattern added: '^x'")
        self.assertBreaks(lambda s: s['properties']['name'].update(pattern='^[a-z]{2,}$'),
                          '/properties/name: pattern changed')

    def test_additional_properties_tightened(self):
        self.assertBreaks(lambda s: s['properties']['labels'].update(additionalProperties=False),
                          '/properties/labels/additionalProperties: additionalProperties tightened to false')
        self.assertBreaks(lambda s: s['properties']['labels']['additionalProperties'].update(maxLength=8),
                          '/properties/labels/additionalProperties: maxLength tightened')

    def test_const_added(self):
        self.assertBreaks(lambda s: s['properties']['name'].update(const='checkout'),
                          '/properties/name: const added')

    def test_const_value_rejected_by_new_type(self):
        old = changed(lambda s: s['properties'].update(mode={'const': 'off'}))
        new = changed(lambda s: s['properties'].update(mode={'type': 'boolean'}))
        self.assertIn('/properties/mode: previously allowed value now rejected: "off"', messages(new, old))

    def test_change_inside_definition(self):
        self.assertBreaks(lambda s: s['$defs']['Ref']['properties'].pop('uid'), '/$defs/Ref/properties/uid: property removed')

    def test_ref_retarget_is_followed(self):
        def mutate(s):
            s['$defs']['NarrowRef'] = {'type': 'object', 'additionalProperties': False,
                                      'properties': {'kind': {'type': 'string'}}}
            s['properties']['ref'] = {'$ref': '#/$defs/NarrowRef'}
        self.assertBreaks(mutate, '/properties/ref/properties/uid: property removed')

    def test_inlined_ref_is_followed(self):
        def mutate(s):
            s['properties']['ref'] = copy.deepcopy(s['$defs']['Ref'])
            s['properties']['ref']['properties']['kind']['minLength'] = 2
        self.assertBreaks(mutate, '/properties/ref/properties/kind: minLength tightened from unset to 2')

    def test_new_allof_constraint(self):
        self.assertBreaks(lambda s: s.update(allOf=[{'required': ['count']}]), '/allOf/0: new allOf constraint')

    def test_pointer_escaping(self):
        def mutate(s):
            s['properties']['a/b~c'] = {'type': 'string'}
            s['required'].append('a/b~c')
        self.assertBreaks(mutate, '/properties/a~1b~0c: new required property')


class VersionTests(unittest.TestCase):
    def test_version_identity_sources(self):
        self.assertEqual(compat.version_identity(BASE), {'$id': 'v1', 'schemaVersion': 'v1'})
        lab = {'properties': {'version': {'const': 'k8g-lab-policy-v3'}}}
        self.assertEqual(compat.version_identity(lab), {'version': 'v3'})
        alpha = {'$id': 'https://k8g.io/schemas/report.v1alpha1.json'}
        self.assertEqual(compat.version_identity(alpha), {'$id': 'v1alpha1'})

    def test_major_bump_allows_breaking_change(self):
        def mutate(s):
            s['$id'] = 'https://k8g.io/schemas/sample.v2.json'
            s['properties']['schemaVersion']['const'] = 'k8g.io/v2'
            s['properties'].pop('count')
        new = changed(mutate)
        [(path, problems, allowed)] = compat.compare_sets({'schemas/sample.json': BASE}, {'schemas/sample.json': new})
        self.assertTrue(problems)
        self.assertEqual(allowed, '$id v1 -> v2')

    def test_breaking_change_without_bump_fails(self):
        new = changed(lambda s: s['properties'].pop('count'))
        [(_, problems, allowed)] = compat.compare_sets({'schemas/sample.json': BASE}, {'schemas/sample.json': new})
        self.assertTrue(problems)
        self.assertIsNone(allowed)

    def test_schema_removed(self):
        [(_, problems, allowed)] = compat.compare_sets({'schemas/sample.v1.json': BASE}, {})
        self.assertEqual(problems, [('/', 'schema removed')])
        self.assertIsNone(allowed)

    def test_schema_removed_with_successor(self):
        [(_, problems, allowed)] = compat.compare_sets({'schemas/sample.v1.json': BASE}, {'schemas/sample.v2.json': BASE})
        self.assertEqual(problems, [('/', 'schema removed')])
        self.assertEqual(allowed, 'superseded by schemas/sample.v2.json')


class GitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = pathlib.Path(self.tmp.name)
        self.env = {**os.environ, 'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_CONFIG_NOSYSTEM': '1'}
        self.git('init', '-q')
        (self.repo / 'schemas').mkdir()
        self.write(BASE)
        self.git('add', '.')
        self.git('-c', 'user.name=test', '-c', 'user.email=test@example.invalid', 'commit', '-q', '-m', 'base')

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *args):
        subprocess.run(['git', '-C', str(self.repo), *args], check=True, env=self.env, capture_output=True)

    def write(self, schema):
        (self.repo / 'schemas' / 'sample.v1.json').write_text(json.dumps(schema))

    def run_main(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = compat.main(['--repo', str(self.repo), *args])
        return code, out.getvalue()

    def test_no_tag_prints_notice(self):
        self.write(changed(lambda s: s['properties'].pop('count')))
        code, out = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn('NOTICE: no v* release tag', out)

    def test_compares_with_latest_tag(self):
        self.git('tag', 'v0.1.0')
        code, out = self.run_main()
        self.assertEqual(code, 0, out)
        self.assertIn('PASS: 1 schema(s) compatible with v0.1.0', out)
        self.write(changed(lambda s: s['properties'].pop('count')))
        code, out = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn('schemas/sample.v1.json: 1 breaking change(s), BREAKING', out)
        self.assertIn('  /properties/count: property removed', out)

    def test_explicit_base(self):
        self.write(changed(lambda s: s['properties']['status']['enum'].remove('failed')))
        code, out = self.run_main('--base', 'HEAD')
        self.assertEqual(code, 1)
        self.assertIn('enum value removed: "failed"', out)


if __name__ == '__main__':
    unittest.main()
