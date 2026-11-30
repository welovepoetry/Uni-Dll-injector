using System;
using System.Collections.Generic;
using System.IO;

namespace UniInjector
{
    /// <summary>Reads the import table of a PE file so missing dependencies can be named.</summary>
    internal static class PeImports
    {
        public static List<string> Read(string path)
        {
            var names = new List<string>();

            try
            {
                byte[] data = File.ReadAllBytes(path);
                if (data.Length < 0x40) return names;
                if (data[0] != (byte)'M' || data[1] != (byte)'Z') return names;

                int pe = BitConverter.ToInt32(data, 0x3C);
                if (pe <= 0 || pe + 24 > data.Length) return names;
                if (BitConverter.ToUInt32(data, pe) != 0x00004550) return names; // "PE\0\0"

                int sectionCount = BitConverter.ToUInt16(data, pe + 6);
                int optionalSize = BitConverter.ToUInt16(data, pe + 20);
                int optional = pe + 24;
                if (optional + 2 > data.Length) return names;

                ushort magic = BitConverter.ToUInt16(data, optional);
                int dataDirectories = optional + (magic == 0x20B ? 112 : 96); // PE32+ vs PE32
                int sectionTable = optional + optionalSize;

                int importDescriptor = RvaToOffset(data, sectionTable, sectionCount, BitConverter.ToInt32(data, dataDirectories + 8));
                if (importDescriptor < 0) return names;

                // IMAGE_IMPORT_DESCRIPTOR is 20 bytes; the list ends with an all-zero entry.
                for (int i = 0; i < 512; i++)
                {
                    int entry = importDescriptor + i * 20;
                    if (entry + 20 > data.Length) break;

                    int originalFirstThunk = BitConverter.ToInt32(data, entry);
                    int nameRva = BitConverter.ToInt32(data, entry + 12);
                    int firstThunk = BitConverter.ToInt32(data, entry + 16);
                    if (originalFirstThunk == 0 && nameRva == 0 && firstThunk == 0) break;

                    int nameOffset = RvaToOffset(data, sectionTable, sectionCount, nameRva);
                    if (nameOffset < 0) break;

                    string name = ReadAscii(data, nameOffset);
                    if (name.Length > 0 && !names.Exists(delegate(string existing)
                        {
                            return string.Equals(existing, name, StringComparison.OrdinalIgnoreCase);
                        }))
                    {
                        names.Add(name);
                    }
                }
            }
            catch (Exception)
            {
            }

            return names;
        }

        private static int RvaToOffset(byte[] data, int sectionTable, int sectionCount, int rva)
        {
            if (rva <= 0) return -1;

            for (int i = 0; i < sectionCount; i++)
            {
                int section = sectionTable + i * 40;
                if (section + 40 > data.Length) break;

                uint virtualSize = BitConverter.ToUInt32(data, section + 8);
                uint virtualAddress = BitConverter.ToUInt32(data, section + 12);
                uint rawSize = BitConverter.ToUInt32(data, section + 16);
                uint rawPointer = BitConverter.ToUInt32(data, section + 20);

                uint size = Math.Max(virtualSize, rawSize);
                if ((uint)rva >= virtualAddress && (uint)rva < virtualAddress + size)
                {
                    long offset = rawPointer + (uint)rva - virtualAddress;
                    return offset >= 0 && offset < data.Length ? (int)offset : -1;
                }
            }

            return -1;
        }

        private static string ReadAscii(byte[] data, int offset)
        {
            var builder = new System.Text.StringBuilder(64);
            for (int i = offset; i < data.Length && builder.Length < 260; i++)
            {
                if (data[i] == 0) break;
                builder.Append((char)data[i]);
            }

            return builder.ToString();
        }
    }
}
