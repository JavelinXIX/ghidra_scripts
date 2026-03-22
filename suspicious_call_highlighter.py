# Highlight and annotate suspicious CALL operands for API hash analysis.
# NOTE:
# - This script is meant to run from Ghidra Script Manager.
# - For Python 3 execution, configure Ghidra to use PyGhidra/Ghidrathon.
# - Variables like `currentProgram` and `monitor` are injected by Ghidra at runtime.
#@author codex
#@category Analysis
#@keybinding
#@menupath
#@toolbar

from java.awt import Color

SCRIPT_TAG = "[SUSP_CALL]"
REASON_STACK = "stack-based call operand"
REASON_REGISTER = "register-based call operand"
REASON_GLOBAL = "global-variable-based call operand"

COLOR_STACK = Color(255, 255, 0)      # yellow
COLOR_REGISTER = Color(255, 165, 0)   # orange
COLOR_GLOBAL = Color(255, 0, 0)       # red

STACK_REG_NAMES = {
    "SP", "ESP", "RSP",
    "BP", "EBP", "RBP",
}


class _NullMonitor:
    def initialize(self, _max_value):
        return

    def setMessage(self, _msg):
        return

    def setProgress(self, _value):
        return

    def checkCanceled(self):
        return

    def isCancelled(self):
        return False


def _get_monitor():
    ghidra_monitor = globals().get("monitor")
    if ghidra_monitor is None:
        return _NullMonitor()
    return ghidra_monitor


def _is_call_instruction(instr):
    return instr is not None and instr.getMnemonicString().upper() == "CALL"


def _normalize_symbol_name(raw_name):
    if raw_name is None:
        return None
    name = raw_name
    while name.startswith("_"):
        name = name[1:]
    for prefix in ("imp_", "imp.", "j_"):
        if name.lower().startswith(prefix):
            name = name[len(prefix):]
    return name


def _is_import_or_thunk_site(addr):
    func = getFunctionContaining(addr)
    if func is None:
        return False
    return func.isThunk() or func.isExternal()


def _symbol_is_probably_import(sym):
    if sym is None:
        return False
    name = sym.getName(True).lower()
    return (
        name.startswith("__imp_")
        or name.startswith("_imp_")
        or ".idata" in name
        or "delay" in name
    )


def _symbol_to_api_name(sym):
    if sym is None:
        return None
    ns = sym.getParentNamespace()
    sym_name = _normalize_symbol_name(sym.getName())
    if sym_name is None:
        return None

    if ns is not None and not ns.isGlobal():
        ns_name = ns.getName()
        if ns_name not in (None, "", "Global"):
            return "%s!%s" % (ns_name, sym_name)
    return sym_name


def _address_to_api_name(addr):
    if addr is None:
        return None

    # Prefer direct function names.
    fn = getFunctionAt(addr)
    if fn is not None:
        sym = fn.getSymbol()
        if sym is not None:
            return _symbol_to_api_name(sym)
        return fn.getName()

    # Then prefer symbol names.
    sym = getSymbolAt(addr)
    if sym is None:
        sym = currentProgram.getSymbolTable().getPrimarySymbol(addr)
    if sym is not None:
        return _symbol_to_api_name(sym)

    # Finally try pointer data that may reference IAT/extern symbols.
    data = getDataAt(addr)
    if data is not None and data.isPointer():
        val = data.getValue()
        if hasattr(val, "getOffset"):
            pointee = toAddr(val.getOffset())
            pointee_sym = getSymbolAt(pointee)
            if pointee_sym is None:
                pointee_sym = currentProgram.getSymbolTable().getPrimarySymbol(pointee)
            if pointee_sym is not None:
                return _symbol_to_api_name(pointee_sym)
    return None


def _resolve_api_name_for_call(instr):
    refs = instr.getOperandReferences(0)
    if refs is None:
        return None

    for ref in refs:
        api_name = _address_to_api_name(ref.getToAddress())
        if api_name:
            return api_name

    return None


def _sanitize_operand_for_x64dbg(op_repr):
    if op_repr is None:
        return None

    text = op_repr.strip()
    for token in (
        "byte ptr ",
        "word ptr ",
        "dword ptr ",
        "qword ptr ",
        "xmmword ptr ",
        "ptr ",
        "ds:",
        "ss:",
        "cs:",
        "es:",
        "fs:",
        "gs:",
    ):
        text = text.replace(token, "")
        text = text.replace(token.upper(), "")
    return text.strip()


def _extract_x64dbg_target_expr(instr):
    op_objects = instr.getOpObjects(0)
    if _is_register_call(op_objects):
        return op_objects[0].getName().lower()

    refs = instr.getOperandReferences(0)
    if refs is not None and len(refs) > 0:
        to_addr = refs[0].getToAddress()
        if to_addr is not None:
            return "[%s]" % str(to_addr)

    op_repr = instr.getDefaultOperandRepresentation(0)
    return _sanitize_operand_for_x64dbg(op_repr)


def _has_stack_base_register(op_objects):
    for obj in op_objects:
        if hasattr(obj, "getName"):
            reg_name = obj.getName().upper()
            if reg_name in STACK_REG_NAMES:
                return True
    return False


def _is_register_call(op_objects):
    if len(op_objects) != 1:
        return False
    obj = op_objects[0]
    return hasattr(obj, "isRegister") and obj.isRegister()


def _is_stack_memory_call(instr, op_objects, op_repr):
    if "[" not in op_repr and "(" not in op_repr:
        return False
    if not _has_stack_base_register(op_objects):
        return False
    return True


def _is_global_memory_call(instr, op_repr):
    if "[" not in op_repr and "(" not in op_repr:
        return False

    refs = instr.getOperandReferences(0)
    if refs is None or len(refs) == 0:
        return False

    for ref in refs:
        to_addr = ref.getToAddress()
        if to_addr is None:
            continue
        if not currentProgram.getMemory().contains(to_addr):
            continue

        sym = getSymbolAt(to_addr)
        if sym is None:
            sym = currentProgram.getSymbolTable().getPrimarySymbol(to_addr)

        if sym is None:
            continue
        if _symbol_is_probably_import(sym):
            continue

        ns = sym.getParentNamespace()
        if ns is not None and ns.isGlobal():
            return True

    return False


def _pick_reason(instr):
    op_objects = instr.getOpObjects(0)
    op_repr = instr.getDefaultOperandRepresentation(0)

    if _is_stack_memory_call(instr, op_objects, op_repr):
        return REASON_STACK, COLOR_STACK

    if _is_register_call(op_objects):
        return REASON_REGISTER, COLOR_REGISTER

    if _is_global_memory_call(instr, op_repr):
        return REASON_GLOBAL, COLOR_GLOBAL

    return None, None


def _clear_existing_script_comment(instr):
    old = instr.getComment(instr.EOL_COMMENT)
    if old is not None and old.startswith(SCRIPT_TAG):
        instr.setComment(instr.EOL_COMMENT, None)


def _annotate(instr, reason, color):
    msg = "%s %s" % (SCRIPT_TAG, reason)
    instr.setComment(instr.EOL_COMMENT, msg)
    setBackgroundColor(instr.getAddress(), color)
    print("%s : %s" % (instr.getAddress(), msg))
    return msg


def _build_x64dbg_log_line(call_addr, api_name):
    escaped = api_name.replace("\"", "\\\"")
    return "log \"CALL %s -> %s\"" % (call_addr, escaped)


def _print_x64dbg_script(entries):
    print("")
    print("=== x64dbg script (copy & paste) ===")
    print("// Generated from suspicious_call_highlighter.py")
    if len(entries) == 0:
        print("// No resolved API calls.")
    else:
        for entry in entries:
            line = _build_x64dbg_log_line(entry["call_addr"], entry["api_name"])
            print(line)
    print("=== end x64dbg script ===")
    print("")


def _emit_x64dbg_trace_script(entries):
    print("")
    print("=== x64dbg API trace script (runtime resolution) ===")
    print("// Paste this into x64dbg script window and run it.")
    print("// It places breakpoints at suspicious CALL instructions found by this Ghidra script.")
    print("// On hit, x64dbg logs the runtime target address and tries to print a symbol/API name.")
    print("")
    if len(entries) == 0:
        print("// No suspicious CALL entries.")
    else:
        for entry in entries:
            addr = entry["call_addr"]
            expr = entry["target_expr"]
            reason = entry["reason"]
            print("// %s : %s" % (addr, reason))
            print("bp %s" % addr)
            print("SetBreakpointSilent %s, 1" % addr)
            print("SetBreakpointFastResume %s, 1" % addr)
            print("bplog %s, \"[API_TRACE] call=%s target={p:%s} symbol={a:%s}\"" % (addr, addr, expr, expr))
            print("")
    print("=== end x64dbg API trace script ===")
    print("")


def _collect_call_count():
    mon = _get_monitor()
    total = 0
    it = currentProgram.getListing().getInstructions(True)
    while it.hasNext() and not mon.isCancelled():
        ins = it.next()
        if _is_call_instruction(ins):
            total += 1
    return total


def main():
    mon = _get_monitor()
    total_calls = _collect_call_count()
    mon.initialize(total_calls)
    mon.setMessage("Scanning CALL instructions...")

    listing = currentProgram.getListing()
    it = listing.getInstructions(True)
    processed_calls = 0
    hits = 0
    resolved_api_hits = []
    trace_entries = []

    while it.hasNext():
        mon.checkCanceled()
        instr = it.next()

        if not _is_call_instruction(instr):
            continue

        processed_calls += 1
        mon.setProgress(processed_calls)

        _clear_existing_script_comment(instr)

        if _is_import_or_thunk_site(instr.getAddress()):
            continue

        reason, color = _pick_reason(instr)
        if reason is None:
            continue

        msg = _annotate(instr, reason, color)
        target_expr = _extract_x64dbg_target_expr(instr)
        if target_expr:
            trace_entries.append({
                "call_addr": str(instr.getAddress()),
                "target_expr": target_expr,
                "reason": reason,
            })

        api_name = _resolve_api_name_for_call(instr)
        if api_name:
            print("%s : resolved_api=%s" % (instr.getAddress(), api_name))
            resolved_api_hits.append({
                "call_addr": str(instr.getAddress()),
                "api_name": api_name,
                "comment": msg,
            })
        hits += 1

    print("Done. scanned CALLs=%d, suspicious=%d" % (processed_calls, hits))
    print("Resolved API names=%d" % len(resolved_api_hits))
    _print_x64dbg_script(resolved_api_hits)
    print("Trace CALL entries=%d" % len(trace_entries))
    _emit_x64dbg_trace_script(trace_entries)


if __name__ == "__main__":
    main()
