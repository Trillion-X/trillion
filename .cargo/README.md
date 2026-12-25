# Cargo configuration

- `config.toml` builds with two jobs at a time and without incremental compilation, so a build leaves the computer usable and the build
  folder stays small.
- `build-targets.json` says for each kind of computer what the program finds there ([build targets](../docs/build-targets.md)).
