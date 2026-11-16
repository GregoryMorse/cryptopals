"""Run a source check with an explicit, measured Windows OS budget.

Lean starts at its separate -M2048 internal flag. An exact-source
interpreter failure can justify -M3072. Larger OS caps have separately
retained exact-source or contained-import baseline memory evidence.
"""
import ctypes
from ctypes import wintypes
from hashlib import sha256
import json
from pathlib import Path
import runpy
import sys

ROOT = Path(__file__).resolve().parents[3]
restart_flag = ROOT / 'outputs/research/mathematics/rsa39-entry-reconfigure.flag'
if restart_flag.is_file():
    notice = dict(intentionalSupervisorReconfiguration=True, stoppedBeforeCompiler=True,
                  module=sys.argv[1], reason=restart_flag.read_text(encoding='utf8').strip())
    (ROOT / 'outputs/research/mathematics/rsa39-entry-reconfigure.json').write_text(
        json.dumps(notice, indent=2) + '\n', encoding='utf8')
    print(json.dumps(notice), flush=True)
    sys.exit(75)
assert sys.platform == 'win32'
cap_mib = int(sys.argv[2])
assert cap_mib in (2048, 3072, 4096, 6144)
module = sys.argv[1]
internal_cap = int(sys.argv[3]) if len(sys.argv) > 3 else 2048
assert internal_cap in (2048,3072,4096)
assert module in json.loads((ROOT/'outputs/research/mathematics/rsa39-entry-registration.json').read_text(encoding='utf8'))['allowedModules']
sys.argv = [sys.argv[0], module, str(internal_cap)]


class BasicLimits(ctypes.Structure):
    _fields_ = [('processTime', ctypes.c_int64), ('jobTime', ctypes.c_int64),
                ('flags', wintypes.DWORD), ('minimumWorkingSet', ctypes.c_size_t),
                ('maximumWorkingSet', ctypes.c_size_t), ('activeProcesses', wintypes.DWORD),
                ('affinity', ctypes.c_size_t), ('priority', wintypes.DWORD), ('scheduling', wintypes.DWORD)]


class IoCounters(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint64) for name in
                ('readOperations', 'writeOperations', 'otherOperations', 'readBytes', 'writeBytes', 'otherBytes')]


class ExtendedLimits(ctypes.Structure):
    _fields_ = [('basic', BasicLimits), ('io', IoCounters), ('processMemory', ctypes.c_size_t),
                ('jobMemory', ctypes.c_size_t), ('peakProcessMemory', ctypes.c_size_t), ('peakJobMemory', ctypes.c_size_t)]


kernel = ctypes.WinDLL('kernel32', use_last_error=True)
kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
kernel.CreateJobObjectW.restype = wintypes.HANDLE
kernel.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
kernel.SetInformationJobObject.restype = wintypes.BOOL
kernel.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
kernel.AssignProcessToJobObject.restype = wintypes.BOOL
kernel.GetCurrentProcess.restype = wintypes.HANDLE
kernel.QueryInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p]
kernel.QueryInformationJobObject.restype = wintypes.BOOL

job = kernel.CreateJobObjectW(None, None)
if not job:
    raise ctypes.WinError(ctypes.get_last_error())
limit = ExtendedLimits()
limit.basic.flags = 0x200 | 0x2000  # JOB_MEMORY | KILL_ON_JOB_CLOSE
limit.jobMemory = cap_mib * 1024 * 1024
if not kernel.SetInformationJobObject(job, 9, ctypes.byref(limit), ctypes.sizeof(limit)):
    raise ctypes.WinError(ctypes.get_last_error())
if not kernel.AssignProcessToJobObject(job, kernel.GetCurrentProcess()):
    raise ctypes.WinError(ctypes.get_last_error())
configured = ExtendedLimits()
if not kernel.QueryInformationJobObject(job, 9, ctypes.byref(configured), ctypes.sizeof(configured), None):
    raise ctypes.WinError(ctypes.get_last_error())
assert configured.jobMemory == limit.jobMemory and configured.basic.flags & 0x200

module = sys.argv[1]
print(json.dumps(dict(module=module, windowsJobMemoryCapMiB=cap_mib, includesCompilerAndController=True)), flush=True)
exit_code = 0
controller_failure = None
try:
    runpy.run_path(str(ROOT / 'outputs/research/mathematics/run_rsa39_entry_source.py'), run_name='__main__')
except SystemExit as stopped:
    exit_code = stopped.code or 0
except BaseException as failure:
    exit_code = 1
    controller_failure = str(failure)
    raise
finally:
    measured = ExtendedLimits()
    if not kernel.QueryInformationJobObject(job, 9, ctypes.byref(measured), ctypes.sizeof(measured), None):
        raise ctypes.WinError(ctypes.get_last_error())
    record = dict(module=module, exitCode=exit_code, internalMemoryCapMiB=internal_cap, windowsJobMemoryCapMiB=cap_mib,
                  peakJobMemoryMiB=round(measured.peakJobMemory / (1024 * 1024), 3),
                  peakProcessMemoryMiB=round(measured.peakProcessMemory / (1024 * 1024), 3))
    if controller_failure is not None:
        record['controllerFailure'] = controller_failure
    path = ROOT / 'outputs/research/mathematics/rsa39-entry-source' / (module + '-windows-memory-' + str(cap_mib) + '.json')
    path.write_text(json.dumps(record, indent=2) + '\n', encoding='utf8')
    if exit_code:
        fingerprint = sha256((ROOT / 'lean' / (module + '.lean')).read_bytes()).hexdigest()[:12]
        source_record = ROOT / 'outputs/research/mathematics/rsa39-entry-source' / (module + '.json')
        setup_id = json.loads(source_record.read_text(encoding='utf8'))['setupSha256'][:12] if source_record.is_file() else 'preflight'
        failure_path = ROOT / 'outputs/research/mathematics/rsa39-entry-development' / (module + '-' + fingerprint + '-' + setup_id + '-internal-' + str(internal_cap) + '-windows-memory-' + str(cap_mib) + '.json')
        failure_path.write_text(json.dumps(record, indent=2) + '\n', encoding='utf8')
    print(json.dumps(record), flush=True)
# The job handle stays open until this controller exits. Closing it earlier
# would terminate this very process along with its owned child compiler.
sys.exit(exit_code)
