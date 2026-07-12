using System;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace FileValidation
{
    public partial class Service1 : ServiceBase
    {
        private readonly CertificateValidator _validator;
        private Thread _workerThread;
        private ManualResetEvent _stopEvent;
        private SafeFileHandle _portHandle;

        public Service1()
        {
            InitializeComponent();
            _validator = new CertificateValidator();
        }

        protected override void OnStart(string[] args)
        {
            _stopEvent = new ManualResetEvent(false);
            _workerThread = new Thread(CommunicationLoop);
            _workerThread.IsBackground = true;
            _workerThread.Start();
        }

        protected override void OnStop()
        {
            if (_stopEvent != null)
            {
                _stopEvent.Set();
            }

            ClosePort();

            if (_workerThread != null && _workerThread.IsAlive)
            {
                _workerThread.Join(TimeSpan.FromSeconds(5));
            }

            if (_stopEvent != null)
            {
                _stopEvent.Close();
                _stopEvent = null;
            }
        }

        private void CommunicationLoop()
        {
            while (_stopEvent != null && !_stopEvent.WaitOne(0))
            {
                if (!EnsureConnected())
                {
                    WaitOrStop(TimeSpan.FromSeconds(2));
                    continue;
                }

                if (!ReceiveAndReply())
                {
                    ClosePort();
                    WaitOrStop(TimeSpan.FromSeconds(1));
                }
            }
        }

        private bool EnsureConnected()
        {
            if (_portHandle != null && !_portHandle.IsInvalid)
            {
                return true;
            }

            SafeFileHandle connectedHandle;
            int hr = MiniSpyNative.FilterConnectCommunicationPort(
                MiniSpyNative.PortName,
                0,
                IntPtr.Zero,
                0,
                IntPtr.Zero,
                out connectedHandle);

            if (hr != 0 || connectedHandle == null || connectedHandle.IsInvalid)
            {
                if (connectedHandle != null)
                {
                    connectedHandle.Dispose();
                }

                return false;
            }

            _portHandle = connectedHandle;
            return true;
        }

        private bool ReceiveAndReply()
        {
            IntPtr requestBuffer = IntPtr.Zero;
            IntPtr eventHandle = IntPtr.Zero;

            try
            {
                int requestSize = Marshal.SizeOf(typeof(MiniSpyNative.FileValidationRequest));
                requestBuffer = Marshal.AllocHGlobal(requestSize);

                eventHandle = MiniSpyNative.CreateEvent(IntPtr.Zero, true, false, null);
                if (eventHandle == IntPtr.Zero)
                {
                    return false;
                }

                MiniSpyNative.OVERLAPPED overlapped = new MiniSpyNative.OVERLAPPED();
                overlapped.hEvent = eventHandle;

                int hr = MiniSpyNative.FilterGetMessage(
                    _portHandle,
                    requestBuffer,
                    (uint)requestSize,
                    ref overlapped);

                if (hr == MiniSpyNative.HrIoPending)
                {
                    uint waitResult = MiniSpyNative.WaitForSingleObject(eventHandle, MiniSpyNative.WaitInfinite);
                    if (waitResult != MiniSpyNative.WaitObject0)
                    {
                        return false;
                    }
                }
                else if (hr != 0)
                {
                    return false;
                }

                MiniSpyNative.FileValidationRequest request =
                    (MiniSpyNative.FileValidationRequest)Marshal.PtrToStructure(
                        requestBuffer,
                        typeof(MiniSpyNative.FileValidationRequest));

                string filePath = request.FilePath;
                bool allow = _validator.Verify(filePath);

                return SendReply(request.Header.MessageId, allow);
            }
            finally
            {
                if (eventHandle != IntPtr.Zero)
                {
                    MiniSpyNative.CloseHandle(eventHandle);
                }

                if (requestBuffer != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(requestBuffer);
                }
            }
        }

        private bool SendReply(ulong messageId, bool allow)
        {
            IntPtr replyBuffer = IntPtr.Zero;

            try
            {
                MiniSpyNative.FileValidationReply reply = new MiniSpyNative.FileValidationReply();
                reply.Header.MessageId = messageId;
                reply.Header.Status = 0;
                reply.Allow = allow;

                int replySize = Marshal.SizeOf(typeof(MiniSpyNative.FileValidationReply));
                replyBuffer = Marshal.AllocHGlobal(replySize);
                Marshal.StructureToPtr(reply, replyBuffer, false);

                int hr = MiniSpyNative.FilterReplyMessage(
                    _portHandle,
                    replyBuffer,
                    (uint)replySize);

                return hr == 0;
            }
            finally
            {
                if (replyBuffer != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(replyBuffer);
                }
            }
        }

        private void ClosePort()
        {
            SafeFileHandle handle = _portHandle;
            _portHandle = null;

            if (handle != null && !handle.IsInvalid)
            {
                handle.Close();
            }
        }

        private bool WaitOrStop(TimeSpan timeout)
        {
            if (_stopEvent == null)
            {
                return true;
            }

            return _stopEvent.WaitOne(timeout);
        }
    }
}
