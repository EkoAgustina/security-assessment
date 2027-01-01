"""Pinned official GitHub Release catalog and SHA-256 checksums for scanner binaries."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ToolAsset:
    """Pinned scanner release metadata for a specific OS/architecture pair."""

    tool: str
    version: str
    repo: str
    asset_name: str
    sha256: str
    archive_format: str
    target_name: str
    optional: bool = False
    companion_files: tuple[str, ...] = ()

    @property
    def url(self) -> str:
        return f"https://github.com/{self.repo}/releases/download/{self.version}/{self.asset_name}"


TOOL_INSTALL_ORDER: tuple[str, ...] = (
    "osv-scanner",
    "gitleaks",
    "actionlint",
    "trivy",
    "syft",
    "grype",
    "opengrep",
    "gh",
    "cosign",
    "scorecard",
)

_RAW_SPECS: dict[str, dict[str, object]] = {
    "osv-scanner": {
        "version": "v2.8.1",
        "repo": "google/osv-scanner",
        "optional": False,
        "assets": {
            ("darwin", "amd64"): (
                "osv-scanner_darwin_amd64",
                "a4c9f489224ef5e0696fb7bb4d85bacdf24b668107af0c072f91298d68662c45",
                "raw",
                "osv-scanner",
            ),
            ("darwin", "arm64"): (
                "osv-scanner_darwin_arm64",
                "93c32a5854767fe0d99a5065ee082d9d9f62a20499b3dae2d0d7d21e62d84fe5",
                "raw",
                "osv-scanner",
            ),
            ("linux", "amd64"): (
                "osv-scanner_linux_amd64",
                "57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f",
                "raw",
                "osv-scanner",
            ),
            ("linux", "arm64"): (
                "osv-scanner_linux_arm64",
                "883a9bd165b837e92a745ec87d7a307d663420009f553d1a78415a399a7d63fc",
                "raw",
                "osv-scanner",
            ),
            ("windows", "amd64"): (
                "osv-scanner_windows_amd64.exe",
                "aa70d283726977941ff7a0f227601f763b359b68d81f24e8514e7fe7b90809af",
                "raw",
                "osv-scanner.exe",
            ),
            ("windows", "arm64"): (
                "osv-scanner_windows_arm64.exe",
                "b69ad6146847a06e01047dd1f67512745fd725289b67394235608943f6a087d9",
                "raw",
                "osv-scanner.exe",
            ),
        },
    },
    "gitleaks": {
        "version": "v8.30.1",
        "repo": "gitleaks/gitleaks",
        "optional": False,
        "assets": {
            ("darwin", "amd64"): (
                "gitleaks_8.30.1_darwin_x64.tar.gz",
                "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709",
                "tar.gz",
                "gitleaks",
            ),
            ("darwin", "arm64"): (
                "gitleaks_8.30.1_darwin_arm64.tar.gz",
                "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5",
                "tar.gz",
                "gitleaks",
            ),
            ("linux", "amd64"): (
                "gitleaks_8.30.1_linux_x64.tar.gz",
                "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
                "tar.gz",
                "gitleaks",
            ),
            ("linux", "arm64"): (
                "gitleaks_8.30.1_linux_arm64.tar.gz",
                "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080",
                "tar.gz",
                "gitleaks",
            ),
            ("windows", "amd64"): (
                "gitleaks_8.30.1_windows_x64.zip",
                "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e",
                "zip",
                "gitleaks.exe",
            ),
            ("windows", "arm64"): (
                "gitleaks_8.30.1_windows_arm64.zip",
                "b95f5e4f5c425cedca7ee203d9afd29597e692c4924a12ed42f970537c72cc0f",
                "zip",
                "gitleaks.exe",
            ),
        },
    },
    "actionlint": {
        "version": "v1.7.12",
        "repo": "rhysd/actionlint",
        "optional": False,
        "assets": {
            ("darwin", "amd64"): (
                "actionlint_1.7.12_darwin_amd64.tar.gz",
                "5b44c3bc2255115c9b69e30efc0fecdf498fdb63c5d58e17084fd5f16324c644",
                "tar.gz",
                "actionlint",
            ),
            ("darwin", "arm64"): (
                "actionlint_1.7.12_darwin_arm64.tar.gz",
                "aba9ced2dee8d27fecca3dc7feb1a7f9a52caefa1eb46f3271ea66b6e0e6953f",
                "tar.gz",
                "actionlint",
            ),
            ("linux", "amd64"): (
                "actionlint_1.7.12_linux_amd64.tar.gz",
                "8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8",
                "tar.gz",
                "actionlint",
            ),
            ("linux", "arm64"): (
                "actionlint_1.7.12_linux_arm64.tar.gz",
                "325e971b6ba9bfa504672e29be93c24981eeb1c07576d730e9f7c8805afff0c6",
                "tar.gz",
                "actionlint",
            ),
            ("windows", "amd64"): (
                "actionlint_1.7.12_windows_amd64.zip",
                "6e7241b51e6817ea6a047693d8e6fed13b31819c9a0dd6c5a726e1592d22f6e9",
                "zip",
                "actionlint.exe",
            ),
            ("windows", "arm64"): (
                "actionlint_1.7.12_windows_arm64.zip",
                "cadcf7ea4efe3a68728893813643cebe1185e5b1d4be5b96245f65c9a4d5ea41",
                "zip",
                "actionlint.exe",
            ),
        },
    },
    "trivy": {
        "version": "v0.77.0",
        "repo": "aquasecurity/trivy",
        "optional": False,
        "allow_missing_platform": True,
        "assets": {
            ("darwin", "amd64"): (
                "trivy_0.77.0_macOS-64bit.tar.gz",
                "80418b41b3371b2013a28d438f6051e0d430ba6619a71efb4bcb423b367fdfd7",
                "tar.gz",
                "trivy",
            ),
            ("darwin", "arm64"): (
                "trivy_0.77.0_macOS-ARM64.tar.gz",
                "83a0ed9b360e31c07b9bdfed3dadea01136f83fbe3b7f6f57112b2aa033783c5",
                "tar.gz",
                "trivy",
            ),
            ("linux", "amd64"): (
                "trivy_0.77.0_Linux-64bit.tar.gz",
                "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6",
                "tar.gz",
                "trivy",
            ),
            ("linux", "arm64"): (
                "trivy_0.77.0_Linux-ARM64.tar.gz",
                "fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595",
                "tar.gz",
                "trivy",
            ),
            ("windows", "amd64"): (
                "trivy_0.77.0_windows-64bit.zip",
                "a9edb7f1fa8cc1617368dc9012a949448f37e0649f3995028bf15d0915115ceb",
                "zip",
                "trivy.exe",
            ),
        },
    },
    "syft": {
        "version": "v1.58.0",
        "repo": "anchore/syft",
        "optional": False,
        "assets": {
            ("darwin", "amd64"): (
                "syft_1.58.0_darwin_amd64.tar.gz",
                "2c9a9b71cc4437e3cf32a4f1ff05867cb4afc8a8f7fa93ee1dc4dcd6de632cc4",
                "tar.gz",
                "syft",
            ),
            ("darwin", "arm64"): (
                "syft_1.58.0_darwin_arm64.tar.gz",
                "24818be31c9473ad791e80802412e0942da8a2747facb53432b0c3053a699053",
                "tar.gz",
                "syft",
            ),
            ("linux", "amd64"): (
                "syft_1.58.0_linux_amd64.tar.gz",
                "8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8",
                "tar.gz",
                "syft",
            ),
            ("linux", "arm64"): (
                "syft_1.58.0_linux_arm64.tar.gz",
                "3d9c44f7ce58599d3bd81461dfec1db79d0df5590485376831b079896448b1e2",
                "tar.gz",
                "syft",
            ),
            ("windows", "amd64"): (
                "syft_1.58.0_windows_amd64.zip",
                "ded1dc54ffa38b527ec49d075ae3725ed1b772582c0388a848cfdaebbae73d5f",
                "zip",
                "syft.exe",
            ),
            ("windows", "arm64"): (
                "syft_1.58.0_windows_arm64.zip",
                "3e22ca65ced65243dcad2002f8e2b80b705aa8666c80d22fde418c83fe179254",
                "zip",
                "syft.exe",
            ),
        },
    },
    "grype": {
        "version": "v0.124.0",
        "repo": "anchore/grype",
        "optional": False,
        "allow_missing_platform": True,
        "assets": {
            ("darwin", "amd64"): (
                "grype_0.124.0_darwin_amd64.tar.gz",
                "99d9e657523dd7299c7ec382ce1ee42749bbd8a1dce9f04dc4fcd4d35b83422e",
                "tar.gz",
                "grype",
            ),
            ("darwin", "arm64"): (
                "grype_0.124.0_darwin_arm64.tar.gz",
                "0b7a3ebc5060c8b5d45c3f888c8d51c7d07b722326618c4bd3b1cfcffc5ed2e8",
                "tar.gz",
                "grype",
            ),
            ("linux", "amd64"): (
                "grype_0.124.0_linux_amd64.tar.gz",
                "eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe",
                "tar.gz",
                "grype",
            ),
            ("linux", "arm64"): (
                "grype_0.124.0_linux_arm64.tar.gz",
                "aa47fcf12b17facbb55c7d620ce2eb819e2bc4a2fd3f1b5a67c416532cb5f145",
                "tar.gz",
                "grype",
            ),
            ("windows", "amd64"): (
                "grype_0.124.0_windows_amd64.zip",
                "e9d699622f579ee1b0d59b2bac2a1acdde839a47f7fe38226310c694c278bcbb",
                "zip",
                "grype.exe",
            ),
        },
    },
    "opengrep": {
        "version": "v2.3.0",
        "repo": "opengrep/opengrep",
        "optional": False,
        "allow_missing_platform": True,
        "assets": {
            ("darwin", "arm64"): (
                "opengrep_osx_arm64",
                "c402e38a0c79ce4bc5c809a4fa32763a88177917e8fdb55a6f92da1603ffa8ce",
                "raw",
                "opengrep",
            ),
            ("darwin", "amd64"): (
                "opengrep_osx_x86",
                "335c2640a4467d5c19793385fdeb384a9637d012cfece3830d59d5173eb71e16",
                "raw",
                "opengrep",
            ),
            ("linux", "arm64"): (
                "opengrep_linux_aarch64",
                "421c14870117f5d49d39ff9b0b1104a66b43ab377b7f6e314ad39271fd1d48cd",
                "raw",
                "opengrep",
            ),
            ("linux", "amd64"): (
                "opengrep_linux_x86",
                "d4bbf1f13eb9d56aca7b4d61a1976fa81008bfe948745852c9d42f93053e9f07",
                "raw",
                "opengrep",
            ),
            ("windows", "amd64"): (
                "opengrep_windows_x86.zip",
                "2797585b44669ebeaa91507abf8604fbeef75c7621fc9a036b9be1c1376270ba",
                "zip",
                "opengrep.exe",
                (
                    "libgcc_s_seh-1.dll",
                    "libgmp-10.dll",
                    "libpcre2-8-0.dll",
                    "libstdc++-6.dll",
                    "libwinpthread-1.dll",
                    "libzstd-1.dll",
                ),
            ),
        },
    },
    "gh": {
        "version": "v2.108.0",
        "repo": "cli/cli",
        "optional": False,
        "assets": {
            ("darwin", "amd64"): (
                "gh_2.108.0_macOS_amd64.zip",
                "6cbee34b495083414c5d24539741b1cd0628ac96f8ee1007ca205f1a4a3f50c4",
                "zip",
                "gh",
            ),
            ("darwin", "arm64"): (
                "gh_2.108.0_macOS_arm64.zip",
                "1d64e18a3b08c9c22109179b4c7e71efee59851afdcf36a67f0dbedbb77dc509",
                "zip",
                "gh",
            ),
            ("linux", "amd64"): (
                "gh_2.108.0_linux_amd64.tar.gz",
                "09e70fd99387e52be0194131aafbac111d3404970ccc0a936f77654bba5f691e",
                "tar.gz",
                "gh",
            ),
            ("linux", "arm64"): (
                "gh_2.108.0_linux_arm64.tar.gz",
                "46bb1b078dc84ce817b6a14dc1eeb3e1d7c7e6c16f61a84b73ed8a2f4466df02",
                "tar.gz",
                "gh",
            ),
            ("windows", "amd64"): (
                "gh_2.108.0_windows_amd64.zip",
                "fbf16c540c4c167fd0b55da15e52cd62ee47a36bdb54e3092583699eff301ef7",
                "zip",
                "gh.exe",
            ),
            ("windows", "arm64"): (
                "gh_2.108.0_windows_arm64.zip",
                "b5c83ab9c836e89ebbe779902495565903b9eddf98688c7bf4af8898693c087e",
                "zip",
                "gh.exe",
            ),
        },
    },
    "cosign": {
        "version": "v3.1.7",
        "repo": "sigstore/cosign",
        "optional": False,
        "allow_missing_platform": True,
        "assets": {
            ("darwin", "amd64"): (
                "cosign-darwin-amd64",
                "95e7b4de8ede9874d7e3550e80ba792341490fa6ad33b8dd704dec9fa86943b6",
                "raw",
                "cosign",
            ),
            ("darwin", "arm64"): (
                "cosign-darwin-arm64",
                "b631fe3891235e5359c0564b789b958862b36cb16ef476954caac7e57c150522",
                "raw",
                "cosign",
            ),
            ("linux", "amd64"): (
                "cosign-linux-amd64",
                "51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe",
                "raw",
                "cosign",
            ),
            ("linux", "arm64"): (
                "cosign-linux-arm64",
                "c84ae4e7cf6e53144927a255cc74f160d737d916332d2e78eec681ec33b90977",
                "raw",
                "cosign",
            ),
            ("windows", "amd64"): (
                "cosign-windows-amd64.exe",
                "be12bfd0f59136ea1c044edbca976a15b448a931239c58e020edc90dd6721695",
                "raw",
                "cosign.exe",
            ),
        },
    },
    "scorecard": {
        "version": "v5.7.0",
        "repo": "ossf/scorecard",
        "optional": True,
        "assets": {
            ("darwin", "amd64"): (
                "scorecard_5.7.0_darwin_amd64.tar.gz",
                "d996794804b497d8bb267b8e7c6d5d91416437218cfbae97ecf85c7030c103dc",
                "tar.gz",
                "scorecard",
            ),
            ("darwin", "arm64"): (
                "scorecard_5.7.0_darwin_arm64.tar.gz",
                "5b9d68508787a16edadabc9559743d0ef8388b730dbccaaf3052788947050202",
                "tar.gz",
                "scorecard",
            ),
            ("linux", "amd64"): (
                "scorecard_5.7.0_linux_amd64.tar.gz",
                "3b08ec0a8681806c3e744ec9210742a502c7d66f06f25523b70f7128738235d3",
                "tar.gz",
                "scorecard",
            ),
            ("linux", "arm64"): (
                "scorecard_5.7.0_linux_arm64.tar.gz",
                "4e1e472e629689aff5877ddf160e3df0d0bc9a94694342d91b17a5f3f83581e2",
                "tar.gz",
                "scorecard",
            ),
            ("windows", "amd64"): (
                "scorecard_5.7.0_windows_amd64.tar.gz",
                "f050ec52248c434764e4f2228cba150151568b8bcc1c2b095d027afe0c32bea2",
                "tar.gz",
                "scorecard.exe",
            ),
            ("windows", "arm64"): (
                "scorecard_5.7.0_windows_arm64.tar.gz",
                "f6ede11a52bbd1e72ff20ed0578a01fd9d5beef4c92f7fa716b7b9cc26ad3ba1",
                "tar.gz",
                "scorecard.exe",
            ),
        },
    },
}


def _build_release_catalog() -> dict[str, dict[tuple[str, str], ToolAsset]]:
    catalog: dict[str, dict[tuple[str, str], ToolAsset]] = {}
    for tool_name, spec in _RAW_SPECS.items():
        version = str(spec["version"])
        repo = str(spec["repo"])
        optional = bool(spec["optional"])
        raw_assets = spec["assets"]
        assert isinstance(raw_assets, dict)
        tool_entries: dict[tuple[str, str], ToolAsset] = {}
        for key, entry in raw_assets.items():
            if len(entry) == 5:
                asset_name, sha256, archive_format, target_name, companions = entry
                companion_files = tuple(companions)
            else:
                asset_name, sha256, archive_format, target_name = entry
                companion_files = ()
            tool_entries[key] = ToolAsset(
                tool=tool_name,
                version=version,
                repo=repo,
                asset_name=asset_name,
                sha256=sha256,
                archive_format=archive_format,
                target_name=target_name,
                optional=optional,
                companion_files=companion_files,
            )
        catalog[tool_name] = tool_entries
    return catalog


RELEASE_CATALOG: dict[str, dict[tuple[str, str], ToolAsset]] = _build_release_catalog()
ALLOW_MISSING_PLATFORM_TOOLS: frozenset[str] = frozenset(
    name for name, spec in _RAW_SPECS.items() if bool(spec.get("allow_missing_platform", False))
)
