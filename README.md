# Darling XAR compatibility

Build this submodule through Darling. Its parent supplies a single pinned
libarchive target and the private format callbacks in `src/libarchive-xar`.
The command and manual in `xar/src`, the SDK header in `gen/include` and
the SDK symlink retain their original paths. The generated header is now
the maintained public interface. No configure or code generation step is needed.

The original [xar-452 distribution](https://github.com/apple-oss-distributions/xar/tree/xar-452)
and its contributors are credited in the retained sources and `xar/LICENSE`.
The implementation in `compat` delegates archive input, output, codecs and
checksums to libarchive. It supplies the public handles, metadata view,
callback dispatch and command-specific options. The old private parser,
autotools and Xcode build files and the uninstalled xar-sig utility that
depended on private structs were retired after [guest validation](https://github.com/burdettadam/darling/actions/runs/50605813549).

Use the parent workflow for host filesystem checks, guest SDK and link checks,
command interchange, PackageKit and XIP. The last original engine revision
was `887bd4f42eb4ac9139a7f621b5811065aa86f3e3`. Roll back with its matching
parent and submodules, never by mixing implementations in one build tree.
