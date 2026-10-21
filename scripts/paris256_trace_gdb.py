"""GDB Python: record P-256 subtraction and one inline-double trace.

Used by ``check_paris256_trace.py`` against its pinned debug builds. This is
loaded *inside GDB* after the historical executable, not by ordinary Python.
"""

import os

import gdb

MASK = (1 << 64) - 1
trace = open(os.environ["PARIS_TRACE_FILE"], "w", encoding="ascii")
subtractions = 0


def words(registers):
    return sum(
        (int(gdb.parse_and_eval("$" + register)) & MASK) << (64 * index)
        for index, register in enumerate(registers)
    )


class Subtraction(gdb.Breakpoint):
    def __init__(self):
        # GDB 16.2 treats the old Go Plan9 symbol oddly as a name breakpoint.
        # Both pinned release builds place this instruction at this address.
        super().__init__("*0x4aad60")

    def stop(self):
        global subtractions
        subtractions += 1
        left = words(("r10", "r11", "r12", "r13"))
        right = words(("r14", "r15", "rdi", "rsi"))
        stack = int(gdb.parse_and_eval("$rsp"))
        caller = int.from_bytes(gdb.selected_inferior().read_memory(stack, 8), "little")
        parent_y = ""
        if subtractions == 871:
            # Go pointDoubleAsm's local y starts 40 bytes above the nested
            # subtraction's stack pointer (8-byte return address + 32).
            y_bytes = gdb.selected_inferior().read_memory(stack + 40, 32)
            parent_y = f"{int.from_bytes(y_bytes, 'little'):064x}"
        trace.write(
            f"S\t{subtractions}\t{left:064x}\t{right:064x}\t{caller:x}\t{parent_y}\n"
        )
        return False


class InlineDoubleOutput(gdb.Breakpoint):
    def __init__(self):
        # First instruction after the y-doubling macro at source line 2225.
        super().__init__("*0x4ac34e")

    def stop(self):
        if subtractions == 871:
            output = words(("r14", "r15", "rdi", "rsi"))
            trace.write(f"D\t{subtractions}\t{output:064x}\n")
        return False


class SubtractionOutput(gdb.Breakpoint):
    def __init__(self):
        # `RET` after the four conditional moves, common to both releases.
        super().__init__("*0x4aada9")

    def stop(self):
        result = words(("r10", "r11", "r12", "r13"))
        trace.write(f"R\t{subtractions}\t{result:064x}\n")
        return False


def finished(_event):
    trace.close()


gdb.events.exited.connect(finished)
Subtraction()
InlineDoubleOutput()
SubtractionOutput()
