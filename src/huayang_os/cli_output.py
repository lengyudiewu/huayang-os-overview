"""Explicit, frozen CLI output adaptation for the existing fixed schemas.

This is not a general JSON Schema implementation. Unknown schema revisions or
keywords fail closed. Existing edit/path/byte and feedback business validation
still run unchanged after this structural check.
"""
import json
from .flow_state import canonical

PROTOCOLS = ('native_json_schema', 'validated_json_object')

class OutputSchemaError(ValueError):
    pass

def protocol(selection):
    connection = (selection or {}).get('profile_snapshot', {}).get('connection', {})
    if connection.get('auth_mode') != 'litellm_api':
        return 'native_json_schema'
    value = connection.get('output_protocol', 'native_json_schema')
    if value not in PROTOCOLS:
        raise OutputSchemaError('cli_output_protocol_unknown')
    return value

def _known_schema(schema):
    from .cli_protocols import FULL_CONTENT_SCHEMA,REPLACE_ONCE_SCHEMA,REVIEW_SCHEMA
    from .feedback_cli import SCHEMA
    if schema not in (FULL_CONTENT_SCHEMA,REPLACE_ONCE_SCHEMA,REVIEW_SCHEMA,SCHEMA):
        raise OutputSchemaError('cli_fixed_schema_unknown')

def wire_prompt(selection, prompt, schema):
    if protocol(selection) == 'native_json_schema':
        return prompt
    _known_schema(schema)
    return (prompt + '\n\nOUTPUT CONTRACT (validated_json_object/v1): Return exactly one JSON object. '
            'No Markdown fences, prose, duplicate keys, NaN or Infinity. The complete required JSON schema follows. '
            'Every required field, type, enum, length and additionalProperties restriction is mandatory. '
            'The host validates this exact schema and the existing business constraints before accepting any result.\n'
            + canonical(schema))

def configure_output(selection, argv, prompt, schema):
    if protocol(selection) == 'native_json_schema':
        return argv,prompt
    from .model_bindings import canonical_sha256
    rendered = wire_prompt(selection,prompt,schema)
    context = selection.get('native_context', {})
    if context.get('wire_prompt_sha256') != canonical_sha256(rendered):
        raise OutputSchemaError('cli_frozen_wire_prompt_changed')
    args=list(argv)
    if args.count('--output-schema') != 1:
        raise OutputSchemaError('cli_schema_argument_missing_or_duplicate')
    index=args.index('--output-schema')
    del args[index:index+2]
    return args,rendered

def _validate(value, schema):
    allowed={'type','additionalProperties','required','properties','items','minItems','maxItems','minLength','maxLength','enum'}
    if set(schema)-allowed:
        raise OutputSchemaError('cli_schema_keyword_unsupported')
    kind=schema.get('type')
    if kind=='object':
        if not isinstance(value,dict):raise OutputSchemaError('cli_schema_object_required')
        properties=schema['properties']
        if (set(schema.get('required',[]))-set(value) or
                schema.get('additionalProperties') is False and set(value)-set(properties)):
            raise OutputSchemaError('cli_schema_object_fields')
        for key,item in value.items():
            if key in properties:_validate(item,properties[key])
    elif kind=='array':
        if (not isinstance(value,list) or len(value)<schema.get('minItems',0)
                or len(value)>schema.get('maxItems',2**31)):
            raise OutputSchemaError('cli_schema_array_bounds')
        for item in value:_validate(item,schema['items'])
    elif kind=='string':
        if (not isinstance(value,str) or len(value)<schema.get('minLength',0)
                or len(value)>schema.get('maxLength',2**31)):
            raise OutputSchemaError('cli_schema_string_bounds')
        try:value.encode('utf8',errors='strict')
        except UnicodeError:raise OutputSchemaError('cli_schema_string_unicode') from None
    elif kind=='boolean':
        if type(value) is not bool:raise OutputSchemaError('cli_schema_boolean_required')
    else:
        raise OutputSchemaError('cli_schema_type_unsupported')
    if 'enum' in schema and value not in schema['enum']:
        raise OutputSchemaError('cli_schema_enum')

def strict_result(raw, schema, *, limit):
    _known_schema(schema)
    if not isinstance(raw,(bytes,str)) or len(raw if isinstance(raw,bytes) else raw.encode('utf8'))>limit:
        raise OutputSchemaError('cli_output_exceeds_bound')
    def pairs(items):
        value={}
        for key,item in items:
            if key in value:raise OutputSchemaError('cli_output_duplicate_key')
            value[key]=item
        return value
    def constant(_):raise OutputSchemaError('cli_output_nonfinite')
    try:
        value=json.loads(raw,object_pairs_hook=pairs,parse_constant=constant)
        _validate(value,schema)
        return value
    except (ValueError,TypeError,UnicodeError,RecursionError) as exc:
        if isinstance(exc,OutputSchemaError):raise
        raise OutputSchemaError('cli_output_invalid_json_or_schema') from None
