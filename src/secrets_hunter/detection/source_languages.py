from pathlib import PurePath


JS_TS_EXTENSIONS_BY_LANGUAGE = {
    "JavaScript": (".js", ".jsx", ".mjs", ".cjs"),
    "TypeScript": (".ts", ".tsx", ".mts", ".cts"),
}
JS_TS_EXTENSIONS = frozenset(
    extension
    for extensions in JS_TS_EXTENSIONS_BY_LANGUAGE.values()
    for extension in extensions
)


def is_python_source(path: str) -> bool:
    return path.endswith(".py")


def is_js_ts_source(path: str | PurePath) -> bool:
    return PurePath(path).suffix.lower() in JS_TS_EXTENSIONS
