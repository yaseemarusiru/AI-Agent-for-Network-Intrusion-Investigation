# Keep Windows awake while this process runs, then run the given script in-process.
# Usage: python -I agent/keep_awake.py agent/run_batch.py <run_batch args>
import ctypes, runpy, sys
ES_CONTINUOUS, ES_SYSTEM_REQUIRED = 0x80000000, 0x00000001
print("keep-awake set:", bool(ctypes.windll.kernel32.SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED)), flush=True)
script = sys.argv[1]
sys.path.insert(0, script.rsplit("/", 1)[0])
sys.argv = sys.argv[1:]
runpy.run_path(script, run_name="__main__")
