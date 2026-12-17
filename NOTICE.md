# Source notices

The simulator launches [Taskbound v1.0.0](https://github.com/nullviper1/taskbound/releases/tag/v1.0.0) in separate local processes from a digest-checked archive. Its MIT license and notices travel inside that archive. The release ZIP of Boundary Receipts excludes the dependency. The Docker image retains the upstream archive with its license intact.

The SARIF validation script comes from Taskbound, copyright 2026 nullviper1, under the same [MIT license](LICENSE). The upstream OASIS schema is downloaded only for validation. The Python MCP SDK supplies the stdio transport. No external service or model is required during a run.
