
import argparse
import sys

from input_loader import load_extension


def cmd_scan(args):
    """
    Load an extension, scan all its JS files, and print the results.
    This is the main command.
    """
    from detectors import scan_file, scan_manifest
    from scoring import score_extension
    from report import print_scan_report

    # Load the extension (works for a folder or a .vsix file)
    try:
        pkg = load_extension(args.target)
    except (FileNotFoundError, ValueError) as error:
        print("[ERROR] " + str(error))
        return 1

    # In JSON mode, skip the header so stdout is clean for scripts
    if not getattr(args, "json", False):
        print_load_summary(pkg)

    # Scan every JavaScript/TypeScript file in the extension
    all_findings = []
    for js_file in pkg.all_js_files:
        file_findings = scan_file(js_file)
        all_findings.extend(file_findings)

    # Also scan package.json for install hooks
    manifest_findings = scan_manifest(pkg.manifest)
    all_findings.extend(manifest_findings)

    # Score all the findings and decide on a verdict
    result = score_extension(all_findings, name=pkg.name, version=pkg.version)

    # Print the report
    print_scan_report(result, as_json=getattr(args, "json", False))

    # Clean up any temporary files (used when loading .vsix archives)
    pkg.cleanup()
    return 0


def cmd_diff(args):
    """
    Compare two versions of an extension and show what changed.
    This detects supply-chain poisoning (Amalfi, ICSE 2022).
    """
    from detectors import scan_file, scan_manifest
    from scoring import score_extension
    from versiondiff import diff_versions
    from report import print_diff_report

    # Scan both the old and new versions
    scan_results = []
    for path in (args.old, args.new):
        try:
            pkg = load_extension(path)
        except (FileNotFoundError, ValueError) as error:
            print("[ERROR] " + str(error))
            return 1

        all_findings = []
        for js_file in pkg.all_js_files:
            file_findings = scan_file(js_file)
            all_findings.extend(file_findings)

        manifest_findings = scan_manifest(pkg.manifest)
        all_findings.extend(manifest_findings)

        result = score_extension(all_findings, name=pkg.name, version=pkg.version)
        scan_results.append(result)
        pkg.cleanup()

    # Compare the two results
    old_result = scan_results[0]
    new_result = scan_results[1]
    diff = diff_versions(old_result, new_result)

    print_diff_report(diff, as_json=getattr(args, "json", False))
    return 0


def print_load_summary(pkg):
    """Print a short summary of what was loaded from the extension folder."""
    print()
    print("=" * 60)
    print("  Extension : {}  v{}".format(pkg.name, pkg.version))
    print("  Folder    : {}".format(pkg.root_dir))
    print("  JS files  : {} file(s) found".format(len(pkg.all_js_files)))
    print("  Entry     : {} entry file(s)".format(len(pkg.entry_files)))
    print("=" * 60)

    if pkg.entry_files:
        print("Entry files (run on install or activate):")
        for entry_file in pkg.entry_files:
            try:
                relative = entry_file.relative_to(pkg.root_dir)
            except ValueError:
                relative = entry_file
            print("  - {}".format(relative))
    else:
        print("  (no entry files found)")

    # Show any install hooks found in package.json
    scripts = pkg.manifest.get("scripts", {})
    hooks_found = {}
    for hook_name in ("preinstall", "install", "postinstall", "prepare"):
        if hook_name in scripts:
            hooks_found[hook_name] = scripts[hook_name]

    if hooks_found:
        print("Install hooks in package.json:")
        for hook_name, command in hooks_found.items():
            print("  [{}]  {}".format(hook_name, command))
    else:
        print("Install hooks: none")


def build_parser():
    """Set up the command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="scanner",
        description="VS Code extension credential-stealer scanner (Amalfi / DONAPI)",
        epilog=(
            "Examples:\n"
            "  python scanner.py tests/malicious/activate-stealer\n"
            "  python scanner.py scan tests/benign/api-caller --json\n"
            "  python scanner.py diff tests/benign/api-caller tests/malicious/activate-stealer\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    subcommands = parser.add_subparsers(dest="command")

    # 'scan' subcommand
    scan_cmd = subcommands.add_parser("scan", help="Scan one extension")
    scan_cmd.add_argument("target", help="Path to extension folder or .vsix file")
    scan_cmd.add_argument("--json", action="store_true", help="Output as JSON")

    # 'diff' subcommand
    diff_cmd = subcommands.add_parser("diff", help="Compare two extension versions")
    diff_cmd.add_argument("old", help="Path to the older version")
    diff_cmd.add_argument("new", help="Path to the newer version")

    return parser


def main():
    """Parse arguments and run the right command."""
    parser = build_parser()
    argv = sys.argv[1:]

    if argv and argv[0] not in ("scan", "diff", "-h", "--help"):
        if len(argv) >= 3 and argv[0] == "--diff":
            # Support the old --diff flag style too
            argv = ["diff"] + argv[1:]
        elif not argv[0].startswith("-"):
            argv = ["scan"] + argv

    args = parser.parse_args(argv)

    if args.command == "scan":
        sys.exit(cmd_scan(args))
    elif args.command == "diff":
        sys.exit(cmd_diff(args))
    else:
        parser.print_help()
        sys.exit(0)


if __name__ == "__main__":
    main()
