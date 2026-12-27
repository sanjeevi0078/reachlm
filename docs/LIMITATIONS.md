# Known Limitations of ReachLM Phase 1 Static Analysis

Phase 1 gates every `unreachable` dismissal behind two independent checks:
1. A conservative two-graph static analyzer (`Precise` vs. `Over-Approximate`) over Python `ast` + `jedi` (`src/reachlm/static/overapprox.py`, `src/reachlm/static/analyzer.py`).
2. An independent name-based AST safety net (`src/reachlm/static/safety_net.py`) that never reuses the call graph; a finding is dismissed as `unreachable` only when both agree. Any disagreement becomes `unresolved` with the causing symbol/line.

However, static Python analysis has fundamental blind spots that users and evaluators must account for:

1. **Third-party library internals are outside the analysis scope.**
   ReachLM parses only the target repository's `.py` files. Call chains that re-enter application callbacks inside installed third-party frameworks (e.g., WSGI/ASGI middleware, ORM hooks, template filters, C-extension callbacks) are modeled conservatively at call boundaries where callbacks, decorators, or repo objects (`closing(C())`, `c = C(); ext(c)`) pass explicitly into external calls, or when a repo class inherits an external base. Opaque factory returns, C extensions, or multi-hop non-local object mutations not directly attributable to a repo class remain outside precision guarantees.

2. **Arbitrary dynamic code execution and runtime plugin/hook loading (e.g., `mkdocs` hooks).**
   - Reachable `eval()`, `exec()`, `globals()`, `compile()`, `importlib.util.spec_from_file_location`, non-constant `runpy`, non-constant `importlib.import_module()` / `__import__()`, non-constant `sys.modules[expr]`, or aliases of these are forced to `unresolved`.
   - Real-world example (`mkdocs`): `mkdocs` loads arbitrary user-supplied hook `.py` files at runtime in `mkdocs/config/config_options.py:1194-1208` (`Hooks._load_hook`) via `importlib.util.spec_from_file_location(name, path)`, `sys.modules[name] = module`, and `spec.loader.exec_module(module)`. Because those user hook files live outside the static repository and could call any PyYAML API (`yaml.unsafe_load`, etc.), leaving `mkdocs` `yaml.unsafe_load` as `unresolved` is the intended, sound result rather than a false `unreachable`.
   - Complex dynamic mutation of `locals()`, `.__dict__[...]`, `ctypes`, `pickle`/`marshal` deserialization, or bytecode manipulation is not modeled semantically and can introduce execution paths if used without triggering one of the guarded dynamic constructs above.

3. **Unmodeled runtime-protocol / monkeypatch constructs outside class/module rules.**
   Phase 1 explicitly models module imports, `<module>` top-level execution, decorator calls and registration (such as `@singledispatch.register`), class-body descriptors (`__set_name__`, `__get__`, `__set__`, `__delete__`), all special methods (`__*__`) and external-base class methods whenever a class is instantiated, subclassed, or passed around in reachable code, plus module-level `__getattr__` and context managers. Dynamic mutation of `sys.meta_path` / import hooks, custom metaclasses overriding runtime object protocols via C extensions, and weakref finalizers attached purely dynamically are **not** expanded automatically.

4. **Flow- and path-insensitivity inside functions.**
   Variable provenance and local constructor inference are intra-procedural and flow-insensitive. Complex aliasing across nested closures, mutated collections passed across multiple modules (`containers.append(...)` in one file, `containers[i]()` in another when not detected via escaped function refs), dynamically constructed string keys, or monkeypatching via aliased intermediate variables may either produce conservative `unresolved` candidate paths or miss non-local aliasing.

5. **Exception-handler, signal, thread, subprocess, and timeout boundaries.**
   Background thread targets (`Thread(target=...)`), signal handlers, `atexit` callbacks, and executor submissions passed directly generate callback candidate edges, whereas cross-process invocations (`subprocess`, `multiprocessing`) or exceptions carrying callables are not tracked across process/runtime boundaries. If static analysis exceeds its configured `timeout_seconds` budget, the analyzer never treats an incomplete graph as safe and returns `unresolved`.

6. **Incomplete static coverage vs. entry-point scope (`tests/` and `docs/` excluded by default).**
   An `unresolved` verdict preserves safety on unmodeled dynamic Python features within a repository, while `unreachable` depends on the completeness of declared/detected entry points (`@route`, `@command`, `if __name__ == "__main__":`, `pyproject.toml` console scripts, `--entry`) and assumes no external monkeypatching or unparsed modules outside the flagged files. Directories named `test`, `tests`, `doc`, or `docs` are excluded from entry-point detection by default so test/doc snippets do not create false production paths; pass `--include-tests` (or `--include-test-docs`) to `reachlm scan` when test or documentation scripts are in scope.
