# Report a security problem

Please don't open a public issue for it. On this repository's page, choose **Security**, then **Report a vulnerability**.
Only the people who look after Trillion see it.

Say what you did, what happened, which version (`trillion --version`) and which system you use.

## What counts

A tool that reads, changes or reaches something it wasn't allowed to is always worth reporting, even if you aren't sure.

## Permissions the command never gives

The Mac part of the library (`crates/computer-sandbox-sbpl`) lists 29 wide permissions, such as the camera, your messages and watching the
keyboard. They are for apps built with the library that ask a person first. The `trillion` command refuses any tool that asks for one. If you find
a way around that, please report it.

## What the walls don't do

[docs/tool-processes.md](docs/tool-processes.md) says how a tool is contained. The known gaps are written beside the code
that has them, in `crates/computer-sandbox-landlock/src/lib.rs` and `crates/computer-sandbox-sbpl/src/lib.rs`. Containment
limits what a tool can touch. It can't judge whether a tool's answer is true.
