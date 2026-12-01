"""Exercise JSX file coverage through the dependency inventory and comparison."""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from dependency_inventory import compare, inspect_files


def inventory(name, source):
    packages = (
        "example-child",
        "example-code",
        "example-following",
        "example-handler",
        "example-props",
        "example-type",
    )
    manifest = {"dependencies": dict.fromkeys(packages, "1.0.0")}
    return inspect_files(
        {name: source.encode(), "package.json": json.dumps(manifest).encode()},
        source_id="example/project",
        ref="fixture",
        owner="maintainer",
    )


class JsxTests(unittest.TestCase):
    def check(self, source, *, name="panel.tsx", base="export const n = 1;"):
        return compare(inventory(name, base), inventory(name, source))

    def test_text_and_nested_markup_do_not_create_dependencies_or_syntax_gaps(self):
        source = """
            export default <main title="'quoted'">
              Today's count: <b>{count}/{total}</b> — require("only-prose").
              <>Next item: <Badge active {...props} /></>
            </main>;
        """
        for name in ("panel.jsx", "panel.tsx"):
            with self.subTest(name=name):
                result = self.check(source, name=name)
                self.assertEqual(result["exit_code"], 0, result)

    def test_expression_attributes_children_and_following_code_retain_real_edges(self):
        source = """
            export default <main
              // The handler runs later.
              title="require('only-data')"
              onClick={() => import("example-handler")}
              {...require("example-props")}
            >Here's a <b>{condition ? <i>{import("example-child")}</i> : null}</b></main>;
            import "example-following";
        """
        result = self.check(source)
        self.assertEqual(result["exit_code"], 2)
        self.assertEqual(result["new_unknowns"], [])
        self.assertEqual(
            {e["name"] for e in result["additions"]},
            {"example-handler", "example-props", "example-child", "example-following"},
        )

    def test_unresolved_expression_still_blocks_including_edits_to_other_jsx_text(self):
        source = 'export default <p>First <b>{import(target)}</b> require("text")</p>;'
        result = self.check(source)
        self.assertEqual(result["exit_code"], 2)
        self.assertIn("Dynamic JavaScript module argument", str(result["new_unknowns"]))
        for before, after in (("First", "Second"), ('require("text")', "// other text")):
            with self.subTest(after=after):
                result = self.check(source.replace(before, after), base=source)
                self.assertEqual(result["changed_unparsed_scopes"], ["panel.tsx"])

    def test_unclosed_and_mismatched_markup_require_review(self):
        for source in (
            "const x = <main><b></main>;",
            "const x = <main>unfinished",
            "const x = <main>{<b>wrong</i>}</main>;",
            "const x = <main>{import(target)</main>;",
        ):
            with self.subTest(source=source):
                result = self.check(source)
                self.assertEqual(result["exit_code"], 2)
                self.assertTrue(result["new_unknowns"])

    def test_generic_signatures_and_expressions_retain_module_resolution(self):
        for source in (
            'type F = <T>(arg: typeof import("example-type")) => T;',
            'const f = <T,>(arg: T) => import("example-type");',
            'const f = <T /* parameter */ extends V>(arg: T) => import("example-type");',
        ):
            with self.subTest(source=source):
                result = self.check(source)
                self.assertEqual(result["new_unknowns"], [])
                self.assertEqual([e["name"] for e in result["additions"]], ["example-type"])

    def test_comparisons_after_non_null_assertions_and_contextual_names_stay_code(self):
        for left in ("item!", "lookup<T>", "context.await", "await", "yield"):
            with self.subTest(left=left):
                result = self.check(
                    f'function select() {{ return {left} <N> import("example-code"); // </N>\n}}'
                )
                self.assertEqual([e["name"] for e in result["additions"]], ["example-code"])

    def test_ordinary_ts_js_and_slash_ambiguity_retain_existing_gaps(self):
        for name in ("script.ts", "script.js"):
            # Angle brackets in these files must not turn the source into JSX data.
            result = self.check(
                'const x = <T> load("sample") && import("example-code");', name=name
            )
            self.assertEqual([e["name"] for e in result["additions"]], ["example-code"])
        result = self.check("function f() {} /pattern/.test(text);")
        self.assertIn("Ambiguous JavaScript slash", str(result["new_unknowns"]))


if __name__ == "__main__":
    unittest.main()
