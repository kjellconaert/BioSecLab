# Plugin Manifest Contract

Plugin manifests are JSON objects validated strictly by `PluginDescriptor` (`schema_version` `1.0`). Registration validates and stores manifests. It never executes plugin code.

A manifest declares:

- `plugin_id`: stable lowercase identifier;
- `version`: semantic version;
- `contract_version`: plugin contract version (currently `1.0`);
- `capabilities`: one or more of `file_identification`, `validator`, `parser`, `workflow_adapter`, `scanner`, `fault_scenario`, `exporter`, `signer`;
- `supported_formats` and `supported_tools`;
- `input_schema` and `output_schema` identifiers;
- `execution`: `builtin` (built-in plugins only), `executable` (single allow-list token, no shell characters, optional `executable_digest`), or `container` (repository reference plus required `container_digest` SHA-256);
- `permissions`: subset of `filesystem_read`, `workspace_write`, `process_execution`;
- `network_required`: false by default; true requires `process_execution`;
- `resource_limits`: positive timeout, CPU, memory, PID, and output capture limits;
- `trust_level`: `builtin` or `local`;
- `provenance`: `source_repository` and `release_id`.

Local manifests must use `trust_level` `local`, must use an `executable` or `container` execution boundary, cannot shadow a built-in plugin, and cannot silently expand permissions, capabilities, or network requirements when updating a plugin version. Unknown fields, command strings with shell characters, mutable container tags, and missing container digests are rejected.

Untrusted plugins must run out-of-process through the safe execution boundary. See `docs/plugins/example-plugin.json` for a complete example and `docs/adr/0006-plugin-process-boundary.md` for the decision.
