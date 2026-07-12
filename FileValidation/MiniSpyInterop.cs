using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace FileValidation
{
    public static class MiniSpyNative
    {
        public const string PortName = @"\\MiniSpyPort";
        public const int RequestFilePathSize = 1024;
        public const int HrIoPending = unchecked((int)0x800703E5);
        public const uint WaitObject0 = 0x00000000;
        public const uint WaitInfinite = 0xFFFFFFFF;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        internal struct FILTER_MESSAGE_HEADER
        {
            public uint ReplyLength;
            public ulong MessageId;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct FILTER_REPLY_HEADER
        {
            public ulong MessageId;
            public int Status;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        internal struct FileValidationRequest
        {
            public FILTER_MESSAGE_HEADER Header;

            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = RequestFilePathSize)]
            public string FilePath;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct FileValidationReply
        {
            public FILTER_REPLY_HEADER Header;

            [MarshalAs(UnmanagedType.U1)]
            public bool Allow;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct OVERLAPPED
        {
            public IntPtr Internal;
            public IntPtr InternalHigh;
            public uint Offset;
            public uint OffsetHigh;
            public IntPtr hEvent;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        internal struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        internal struct WINTRUST_DATA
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

        internal enum WinTrustDataUIChoice : uint
        {
            All = 1,
            None = 2,
            NoBad = 3,
            NoGood = 4
        }

        internal enum WinTrustDataRevocationChecks : uint
        {
            None = 0,
            WholeChain = 1
        }

        internal enum WinTrustDataChoice : uint
        {
            File = 1,
            Catalog = 2,
            Blob = 3,
            Signer = 4,
            Certificate = 5
        }

        internal enum WinTrustDataStateAction : uint
        {
            Ignore = 0,
            Verify = 1,
            Close = 2,
            AutoCache = 3,
            AutoCacheFlush = 4
        }

        [Flags]
        internal enum WinTrustDataProvFlags : uint
        {
            None = 0
        }

        internal enum WinTrustDataUIContext : uint
        {
            Execute = 0,
            Install = 1
        }

        [DllImport("FltLib.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern int FilterConnectCommunicationPort(
            string lpPortName,
            uint dwOptions,
            IntPtr lpContext,
            ushort wSizeOfContext,
            IntPtr lpSecurityAttributes,
            out SafeFileHandle hPort);

        [DllImport("FltLib.dll", SetLastError = true)]
        internal static extern int FilterGetMessage(
            SafeFileHandle hPort,
            IntPtr lpMessageBuffer,
            uint dwMessageBufferSize,
            ref OVERLAPPED lpOverlapped);

        [DllImport("FltLib.dll", SetLastError = true)]
        internal static extern int FilterReplyMessage(
            SafeFileHandle hPort,
            IntPtr lpReplyBuffer,
            uint dwReplyBufferSize);

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
        internal static extern uint WinVerifyTrust(
            IntPtr hwnd,
            ref Guid pgActionID,
            ref WINTRUST_DATA pWVTData);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern IntPtr CreateEvent(
            IntPtr lpEventAttributes,
            bool bManualReset,
            bool bInitialState,
            string lpName);

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern uint WaitForSingleObject(
            IntPtr hHandle,
            uint dwMilliseconds);
    }
}