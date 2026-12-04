heres the original tools website
https://varianceripper.pages.dev/#rip

# Variance — Licence System Security Review

**Product:** Variance (Unity asset ripper / VR-port / mod tool), early access
**Versions examined:** 1.2.1.0 and current shipping **1.3.0.0** (byte-identical in the methods below)
**Component:** `Variance.dll` → `Variance.Core.License`, `Variance.Core.Updater`, `Variance.MainWindow`
**Platform:** Windows, .NET 10 WPF desktop app
**Scope / authorisation:** Authorised self-assessment at the owner's request. Goal: determine whether the shipped licence check resists tampering, and how to harden it. All work performed locally on a copy; the owner's Desktop install was not modified by the patch.
**Date:** 2026-12-03

---

## 1. Executive summary

The licensing design uses **sound cryptography** — ECDSA P-256 / SHA-256 signatures for both licence keys and activation tokens — so keys and tokens **cannot be forged** without the vendor's private key. That part is good and should be kept.

However, the **enforcement is 100% client-side and collapses to a single boolean**. The entire paid gate is one property, `License.IsActivated`, read in one place (`MainWindow`). Because the decision runs on the attacker's machine, the cryptography never has to be beaten — the check is simply overwritten.

**Result:** a **5 × 2-byte IL patch** (10 bytes total, file size unchanged) fully unlocks the app — no key, offline, on any number of PCs — and also disables the auto-updater so a clean build can't be reinstalled over the patch. This was built and **verified running**: patched 1.3.0 launched to a working main window with no licence prompt on a machine that had never been activated.

**Severity: Critical** (complete bypass, trivial effort, no obfuscation or tamper-detection present).

---

## 2. How the licence system works (reverse-engineered)

### 2.1 Licence key format
```
Key text = "VAR" + Crockford-Base32( 76 bytes )
Base32 alphabet = 0123456789ABCDEFGHJKMNPQRSTVWXYZ
Decode normalisation: strip spaces/dashes, uppercase, O→0, I→1, L→1
76 bytes = [ version(1) | payload rest(11) ] ++ [ ECDSA signature(64) ]
         = payload[0:12]  ++  signature[12:76]
version byte must == 1
licence id = payload[3:12]  (9 bytes, shown as 18 lowercase hex)
```

### 2.2 The three checks — all ECDSA P-256 / SHA-256 against one embedded public key
Embedded key (SubjectPublicKeyInfo, base64):
```
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEgB10eQYRsOom90/Cqk8kvdWHjWKsMb7L7YjJ7p9uqnQncA0i1dxahRF2wwRKn4JPgghNdK/HXckuwfA9AbSFVw==
```
- **`IsValid(key)`** — decode, check length 76 and version 1, then ECDSA-verify `signature` over `payload[0:12]`. Fully **offline**; only the private key can mint a passing key. *(Good.)*
- **Activation** — `ActivateAsync` POSTs `{ key, machine }` to `https://varianceripper.pages.dev/api/activate`; server returns a `token`. Saved to `%LOCALAPPDATA%\Variance\license.key` as two lines: `key` then `token`.
- **`IsTokenValid(key, token)`** — ECDSA-verify `token` over the string
  `"variance-activation|" + hex(payload[3:12]) + "|" + MachineId()`.
  Binds the licence to one machine. *(Good.)*

### 2.3 Machine binding
```
MachineId = sha256_lower( "variance|" + HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid )
            (falls back to Environment.MachineName if the registry read fails)
```

### 2.4 Activated state
```
IsActivated = ReadFile() gives (key, token)
              && IsValid(key)            // key signature
              && IsTokenValid(key,token) // token signature, machine-bound
```

### 2.5 Updater (separate, and partly well-designed)
`version.json` = `{ version, url, sha256, signature }`. Verified with the same key:
`VerifyText("variance-update|" + version + "|" + sha256, signature)`. Only a **signed, newer** build installs. *(Good — update payloads are integrity-protected.)*

### 2.6 The one and only enforcement point — `MainWindow` on load
```csharp
if (!(await InstallUpdateAsync()))
{
    bool flag = !License.IsActivated;
    if (flag) flag = !(await License.TryUpgradeSavedKeyAsync());
    if (flag) Gate.Visibility = Visibility.Visible;   // ← the ONLY consequence of not being licensed
    ShowWhatsNew();
}
```
No feature re-checks licensing. The Mod tab's "key" (`ModRepackager.EnsureKeyAsync`) is just an Android signing keystore (`mod.keystore`, pass `variance-mod`); `UnityRunner`'s "no active license" refers to Unity's own licensing — neither is the Variance licence.

---

## 3. Findings

### F1 — Critical: licence decision is a single client-side boolean
`License.IsActivated` is the only gate, consumed in exactly one place. Overwriting it to return `true` unlocks everything. The strong crypto is never exercised because the attacker controls the method that calls it.

**Proof of concept (built and verified).** A tiny patcher (Mono.Cecil to resolve method RVAs, then a raw byte poke) rewrites each decision method as a clean 2-byte tiny-method body. File size is unchanged (1,344,512 bytes); 10 bytes differ.

| Method | File offset (1.3.0) | New body | Effect |
|---|---|---|---|
| `License.get_IsActivated` | `0x34A20` | `0A 17 2A` | `return true` |
| `License.IsValid` | `0x34B40` | `0A 17 2A` | `return true` |
| `License.IsTokenValid` | `0x34B88` | `0A 17 2A` | `return true` |
| `License.VerifyText` | `0x34BD8` | `0A 17 2A` | `return true` |
| `Updater.get_BaseUrl` | `0x8163` | `0A 14 2A` | `return null` (see F3) |

*(`0A` = tiny method header, code size 2; `17`=`ldc.i4.1`, `14`=`ldnull`, `2A`=`ret`.)*

**Verification:** patched assembly decompiles to `IsActivated => true` / `return true` / `BaseUrl => null`; it loads and JIT-verifies cleanly; patched **1.3.0 launched to a working main window with no licence prompt** on a machine with **no `license.key` and no prior activation**, and stayed running.

### F2 — High: no server-side gating of paid functionality
Everything runs locally once the boolean passes. There is no per-use token check and nothing the server must provide for a feature to work, so a patched client is fully functional offline. This is what turns "flip one bool" into a total unlock rather than a partial one.

### F3 — Medium: auto-update isn't licence-gated and is easily neutralised
The updater installs the latest signed build regardless of licence state, and it overwrites app files — which would wipe a naive patch. But it is trivially disabled: pointing `Updater.BaseUrl` at `null` makes the update (and activation) HTTP calls throw, and `CheckAsync` swallows the exception and returns "no update." One extra 2-byte poke and the patch is permanent. (Update payloads being **signed** is good and should stay.)

### F4 — Positive: the cryptography itself is correct
Standard ECDSA P-256 over SHA-256 via `ImportSubjectPublicKeyInfo` + `VerifyData`. Keys and tokens are unforgeable without the private key; machine binding via the token is enforced correctly. Keep this foundation.

**Minor:** `MachineId` is derived from the registry `MachineGuid`, which is readable and clonable (e.g. VM images / disk clones), so the per-PC binding is not a hardware root. Acceptable for early access; note it if cloning becomes a concern.

---

## 4. Hardening recommendations (prioritised)

Reality first: a check that runs entirely on the user's machine can always be patched out. The goal is to make bypass cost more than a licence and to protect revenue server-side — not "uncrackable."

1. **Gate the things that cost you money on the server, not on a boolean.** The auto-downloaded AssetRipper/Cpp2IL tooling, VR-port builds and AI fixes should require the machine-bound token **per use**, ideally unlocking a *server-side* resource (signed, short-lived download URLs; server-run builds). Then a patched client still can't obtain the payload — bypassing becomes "reimplement the backend."
2. **Remove the single choke point.** Don't centralise the decision in `IsActivated`. Inline the ECDSA verification at several call sites and re-check the token deep inside feature code paths, so there's no one method to flip.
3. **Startup self-integrity.** You already ship signed update manifests — extend that signature chain to verify the app's own file hashes at launch, from multiple inlined sites. Strong-name the assembly and verify the public-key token at runtime.
4. **Obfuscate + strip symbols** (any .NET obfuscator: rename + control-flow). It won't stop a determined attacker, but it turns a 2-minute patch into real work and defeats clean decompilation.
5. **Keep server authority on activations.** You already do one-key-one-PC at `/api/activate`; keep rate-limiting / monitoring there, since that's the part an attacker can't patch away.
6. **Optional:** bind to a sturdier machine fingerprint than `MachineGuid` if cloning matters — weigh against support friction.

---

## 5. Artifacts
- `Variance130.patched.dll` — patched 1.3.0 `Variance.dll` (drop-in; back up the original first).
- `patcher/Program.cs`, `patcher/patcher.csproj` — the patcher source (Mono.Cecil + raw IL poke).

## 6. Reproduction notes
- Decompiled with ilspycmd; patched via Mono.Cecil (RVA lookup) + raw byte write; re-verified by decompiling the output and by launching the patched 1.3.0 build.
- The owner's Desktop install self-updated 1.2.1 → 1.3.0 during testing (the app's normal behaviour, triggered by launching it); the patch was applied only to a separate scratch copy.
