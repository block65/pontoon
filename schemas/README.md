# Configuration schemas

These JSON Schemas describe pontoon's configuration, as the
[configuration design](../docs/design/configuration/README.md) lays it out.
They are not an exact schema for every legacy parser coercion.

- [project.schema.json](project.schema.json): one project, used for local
  `pontoon.yml`, explicit `-f` files, and each entry in global `projects`.
- [global.schema.json](global.schema.json): the host-controlled catalog of
  projects, profiles, secret files, and directory mappings. Its project entries
  reference `project.schema.json` directly.

Both use JSON Schema Draft 2020-12. Keep the two files together so the relative
reference resolves. No hosted schema URL is assumed. YAML language servers can
associate files using a `yaml-language-server: $schema=...` comment, as shown in
[the global example](../docs/design/configuration/config.proposed.yml) and
[the standalone project](../docs/design/configuration/project.proposed.yml).
YAML must be parsed into JSON-compatible values before validation.

Objects reject unknown fields, except project-level `x-` extension fields.
A project cannot contain global directory mappings, profiles or secret
sources; a service's `secrets` only names what it asks for. Global `secrets`
name keychain items, absolute files or variables of pontoon's own environment,
and keychain lookups always carry `application=pontoon`, which no configuration
can set.

The runtime reads every field of both schemas. A directory mapping may omit a
profile when no attachments or secrets are needed. Profiles grant exports and
bind the exports' credentials to secrets; a credential names the one
destination and header its secret may go to, not where consumers may connect.
An export's type is `http-proxy` or `tcp`.

Schema validation checks structure, required fields, enums, ports, and selected
local constraints. Runtime validation must check references between projects,
services, networks, inputs, exports, credentials, profiles, and secrets; authorization;
cycles; instance name collisions; reserved CLI project names; canonical paths;
address validity; network isolation; and resource availability. A structurally
valid document is not an authorization or proof that a topology can start.

The schemas describe configuration before interpolation. Numeric fields require
numbers; support for interpolated expressions in those fields remains undecided.
Relative project paths resolve from the containing configuration file.
Directory mappings and host secret paths are absolute. Directory input values
in global mappings are absolute; project mount sources may reference inputs.

## astru

Every setting in both schemas carries an `astru` keyword for
[astru](https://github.com/block65/astru): the power the setting hands over
and the words for asking a person about it. `pontoon.yml` is the project
file, which arrives by clone and pull; `config.yml` is the global one.
Pontoon itself does not read the keyword, and validators of `pontoon.yml`
ignore it.

The schemas' `$schema` names astru's meta-schema, which is JSON Schema 2020-12
plus one requirement: every place a value may be written carries an `astru`
rule, or describes what it holds. An editor that follows `$schema` marks a
setting added without one, and `cargo test` (`tests/schemas.rs`) fails on it.
The same tests check every example and golden `pontoon.yml` against
`project.schema.json`, and its reserved names against the ones pontoon refuses.

- `astru check --schema schemas/project.schema.json pontoon.yml` lists the
  settings of a `pontoon.yml` that are new or changed since you approved
  them; `astru approve` asks about each. `global.schema.json` does the same
  for `config.yml`.
