using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace FileValidation
{
    public class CertificateValidator
    {
        private const string TrustedSignerName = "NCR Corporation India Pvt Ltd";
        private const string TestOutputPath = @"C:\SignatureCheckTest.txt";

        /// <summary>
        /// Verifies that the file is Authenticode-signed, that the signature is valid,
        /// that the certificate is not expired, and that the signer matches the expected name.
        /// The result is also written to the output file.
        /// </summary>
        public bool Verify(string filePath)
        {
            if (string.IsNullOrWhiteSpace(filePath))
            {
                WriteOutput(filePath, "<none>", false, "Invalid file path");
                return false;
            }

            if (!HasValidAuthenticodeSignature(filePath))
            {
                WriteOutput(filePath, "<none>", false, "Auth failed");
                return false;
            }

            try
            {
                X509Certificate certificate = X509Certificate.CreateFromSignedFile(filePath);

                using (X509Certificate2 certificate2 = new X509Certificate2(certificate))
                {
                    string publisher = certificate2.GetNameInfo(X509NameType.SimpleName, false);
                    bool result = string.Equals(
                        publisher != null ? publisher.Trim() : null,
                        TrustedSignerName,
                        StringComparison.OrdinalIgnoreCase);

                    WriteOutput(filePath, publisher, result, null);
                    return result;
                }
            }
            catch (CryptographicException)
            {
                WriteOutput(filePath, "<none>", false, "CryptographicException");
                return false;
            }
            catch (NotSupportedException)
            {
                WriteOutput(filePath, "<none>", false, "NotSupportedException");
                return false;
            }
            catch (ArgumentException)
            {
                WriteOutput(filePath, "<none>", false, "ArgumentException");
                return false;
            }
        }

        private static void WriteOutput(string filePath, string publisher, bool result, string error)
        {
            try
            {
                string text =
                    "File: " + (string.IsNullOrWhiteSpace(filePath) ? "<none>" : filePath) + Environment.NewLine +
                    "Publisher: " + (string.IsNullOrWhiteSpace(publisher) ? "<none>" : publisher) + Environment.NewLine +
                    "Result: " + result + Environment.NewLine +
                    "Error: " + (string.IsNullOrWhiteSpace(error) ? "<none>" : error);

                File.WriteAllText(TestOutputPath, text);
            }
            catch
            {
                // Ignore logging failures so Verify still returns the validation result.
            }
        }

        /// <summary>
        /// Uses WinVerifyTrust to validate the Authenticode signature at the OS level.
        /// </summary>
        private static bool HasValidAuthenticodeSignature(string filePath)
        {
            WINTRUST_FILE_INFO fileInfo = new WINTRUST_FILE_INFO
            {
                cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)),
                pcwszFilePath = filePath,
                hFile = IntPtr.Zero,
                pgKnownSubject = IntPtr.Zero
            };

            IntPtr fileInfoPtr = IntPtr.Zero;

            WINTRUST_DATA trustData = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA)),
                pPolicyCallbackData = IntPtr.Zero,
                pSIPClientData = IntPtr.Zero,
                dwUIChoice = WinTrustDataUIChoice.None,
                fdwRevocationChecks = WinTrustDataRevocationChecks.None,
                dwUnionChoice = WinTrustDataChoice.File,
                pInfoStruct = IntPtr.Zero,
                dwStateAction = WinTrustDataStateAction.Ignore,
                hWVTStateData = IntPtr.Zero,
                pwszURLReference = null,
                dwProvFlags = WinTrustDataProvFlags.None,
                dwUIContext = WinTrustDataUIContext.Execute
            };

            try
            {
                fileInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
                Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);
                trustData.pInfoStruct = fileInfoPtr;

                Guid action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
                uint result = WinVerifyTrust(IntPtr.Zero, ref action, ref trustData);

                return result == 0;
            }
            finally
            {
                if (fileInfoPtr != IntPtr.Zero)
                {
                    Marshal.DestroyStructure(fileInfoPtr, typeof(WINTRUST_FILE_INFO));
                    Marshal.FreeHGlobal(fileInfoPtr);
                }
            }
        }

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
        private static extern uint WinVerifyTrust(
            IntPtr hwnd,
            ref Guid pgActionID,
            ref WINTRUST_DATA pWVTData);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_DATA
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public WinTrustDataUIChoice dwUIChoice;
            public WinTrustDataRevocationChecks fdwRevocationChecks;
            public WinTrustDataChoice dwUnionChoice;
            public IntPtr pInfoStruct;
            public WinTrustDataStateAction dwStateAction;
            public IntPtr hWVTStateData;
            public string pwszURLReference;
            public WinTrustDataProvFlags dwProvFlags;
            public WinTrustDataUIContext dwUIContext;
        }

        private enum WinTrustDataUIChoice : uint
        {
            All = 1,
            None = 2,
            NoBad = 3,
            NoGood = 4
        }

        private enum WinTrustDataRevocationChecks : uint
        {
            None = 0,
            WholeChain = 1
        }

        private enum WinTrustDataChoice : uint
        {
            File = 1,
            Catalog = 2,
            Blob = 3,
            Signer = 4,
            Certificate = 5
        }

        private enum WinTrustDataStateAction : uint
        {
            Ignore = 0,
            Verify = 1,
            Close = 2,
            AutoCache = 3,
            AutoCacheFlush = 4
        }

        [Flags]
        private enum WinTrustDataProvFlags : uint
        {
            None = 0
        }

        private enum WinTrustDataUIContext : uint
        {
            Execute = 0,
            Install = 1
        }
    }
}
