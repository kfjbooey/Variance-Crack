using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Mono.Cecil;

class Program
{
    // Map an RVA to a file offset using the PE section table.
    static int RvaToOffset(byte[] b, uint rva)
    {
        int peOff = BitConverter.ToInt32(b, 0x3C);
        int nSec = BitConverter.ToUInt16(b, peOff + 6);
        int sizeOpt = BitConverter.ToUInt16(b, peOff + 20);
        int secTab = peOff + 24 + sizeOpt;
        for (int i = 0; i < nSec; i++)
        {
            int s = secTab + i * 40;
            uint vsize = BitConverter.ToUInt32(b, s + 8);
            uint vaddr = BitConverter.ToUInt32(b, s + 12);
            uint praw = BitConverter.ToUInt32(b, s + 20);
            if (rva >= vaddr && rva < vaddr + vsize)
                return (int)(praw + (rva - vaddr));
        }
        throw new Exception("RVA not in any section: 0x" + rva.ToString("x"));
    }

    static int Main(string[] args)
    {
        string inPath = args[0], outPath = args[1];
        var asm = AssemblyDefinition.ReadAssembly(inPath);
        var t = asm.MainModule.GetType("Variance.Core.License");
        if (t == null) { Console.WriteLine("License type not found"); return 2; }

        // (typeFullName, methodName, [il byte 0], [il byte 1], label)
        var plan = new (string type, string method, byte op0, byte op1, string label)[]
        {
            ("Variance.Core.License", "get_IsActivated", 0x17, 0x2A, "return true"),
            ("Variance.Core.License", "IsValid",         0x17, 0x2A, "return true"),
            ("Variance.Core.License", "IsTokenValid",    0x17, 0x2A, "return true"),
            ("Variance.Core.License", "VerifyText",      0x17, 0x2A, "return true"),
            // Neutralize the auto-updater so it can't reinstall a clean build over the patch:
            // BaseUrl -> null  => update/activation HTTP calls throw & are swallowed -> no update.
            ("Variance.Core.Updater", "get_BaseUrl",     0x14, 0x2A, "return null"),
        };

        var jobs = new List<(string label, uint rva, byte op0, byte op1)>();
        foreach (var (typeName, method, op0, op1, label) in plan)
        {
            var ty = asm.MainModule.GetType(typeName);
            var m = ty?.Methods.FirstOrDefault(x => x.Name == method);
            if (m == null) { Console.WriteLine("  (not found) " + typeName + "::" + method); continue; }
            jobs.Add(($"{typeName.Split('.').Last()}::{method} ({label})", (uint)m.RVA, op0, op1));
        }
        asm.Dispose();

        byte[] b = File.ReadAllBytes(inPath);
        foreach (var (label, rva, op0, op1) in jobs)
        {
            int off = RvaToOffset(b, rva);
            // Rewrite the whole method as a CLEAN tiny-header body of exactly 2 IL bytes,
            // so no trailing bytes remain inside the declared code size to fail verification.
            // Tiny header byte = (codeSize << 2) | 0x2; codeSize = 2  ->  (2<<2)|2 = 0x0A.
            byte old = b[off];
            b[off]     = 0x0A; // tiny header, code size = 2
            b[off + 1] = op0;
            b[off + 2] = op1;
            Console.WriteLine($"  patched {label,-34} off=0x{off:x} oldhdr=0x{old:x2} -> 0A {op0:x2} {op1:x2}");
        }
        File.WriteAllBytes(outPath, b);
        Console.WriteLine("wrote " + outPath + "  (" + b.Length + " bytes, same size as original)");
        return 0;
    }
}
