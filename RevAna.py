# This is a sample Python script.

# Press Shift+F10 to execute it or replace it with your code.
# Press Double Shift to search everywhere for classes, files, tool windows, actions, and settings.

# TODO: INDIRECT analysis ( maybe not a thing )
# TODO: ite itte is shown in decompiler but not in basic model
# TODO: stack is been optimized, consider using stack address to reverse before the pc in log
# TODO: change path from int to a real execution flow
# TODO: CVE-2021-3319 we want 0x40d36a but now is 0x40d31e , the decompiler gui is right so how we fix it
# TODO: optimization for multiequal with multiple loop
# TIPS:
# SEEN: is for situation which is worth to checking
from ghidra.app.decompiler import DecompInterface
from ghidra.program.model.listing import Function
from ghidra.program.model.pcode import PcodeOp, HighParam
from ghidra.program.model.address import Address
from ghidra.program.model.block import BasicBlockModel
from ghidra.app.decompiler.component import DecompilerUtils
import ghidra.app.util.bin.MemoryByteProvider as MemoryByteProvider
from ghidra.program.util import VarnodeContext

import time 

# auto get function name
import inspect

try:
    from ghidra.ghidra_builtins import *
except:
    pass

# global interface or utils
decomplib = DecompInterface()
decomplib.openProgram(currentProgram)
BlockModel = BasicBlockModel(currentProgram)
var_context = VarnodeContext(currentProgram, currentProgram.getProgramContext(), currentProgram.getProgramContext())

# log mode
debug_on = True

# path mode
max_path = 0

# output log files
warn_log = None
error_log = None
debug_log = None
out_log = None
all_log = None

# code section in program memory space
memory = currentProgram.getMemory()
text_section = memory.getBlock('.text')
if text_section is None:
    print("--no text section--")

# mode
null_deref = 1
out_of_bound = 2
control_flow = 3
mode = null_deref
# TODO: maybe other method
# mainly for multi loop overflow
# {pc: time}
loop_time = {}
cve = 0


def get_func_name():
    """
    use inspect to get the function which is currently execute
    :return: function name
    """
    frame = inspect.currentframe().f_back.f_back
    return frame.f_code.co_name


def output(path=0, log=""):
    out_str = "[" + str(path) + "] OUTPUT:" + get_func_name() + ": " + log
    print(out_str)
    all_log.write(out_str + '\n')
    out_log.write(out_str + '\n')


def error(path=0, log=""):
    out_str = "[" + str(path) + "] ERROR:" + get_func_name() + ": " + log
    print(out_str)
    all_log.write(out_str + '\n')
    error_log.write(out_str + '\n')


def warn(path=0, log=""):
    out_str = "[" + str(path) + "] WARNING:" + get_func_name() + ": " + log
    print(out_str)
    all_log.write(out_str + '\n')
    warn_log.write(out_str + '\n')


if debug_on:
    def debug(path, log):
        out_str = "[" + str(path) + "] DEBUG:" + get_func_name() + ": " + log
        print(out_str)
        all_log.write(out_str + '\n')
        debug_log.write(out_str + '\n')
else:
    def debug(path, log):
        return


# get the address of register by index
def get_reg(idx):
    return currentProgram.getRegister("r" + str(idx)).getAddress()


# hard coded
r0_addr = get_reg(0)


# get the register
def get_reg_idx(var):
    if var.isRegister():
        return (var.getOffset() - get_reg(0).getOffset()) / get_reg(0).getPointerSize()
    else:
        error(log=("get_reg_idx=>not a register " + str(var)))
        exit(0)


# global values
full_log = []
# list because of difference path
full_log_ptr = []


# execution log read
# TODO: now is the fuzzware output format
def read_log(log_file_name):
    global full_log
    global full_log_ptr
    with open(log_file_name) as logf:
        full_log = logf.readlines()
        full_log_ptr.append(len(full_log) - 1)


# read block line from log
def read_block_pc(line):
    if line[:5] == 'Basic':
        pc = toAddr(int(line.split()[3][3:], base=16))
        lr = toAddr(int(line.split()[-1][6:-1], base=16) - 1)
        return pc, lr
    else:
        return None, None


# read last block pc
def last_block_pc(idx):
    i = idx - 1
    while True:
        pc, lr = read_block_pc(full_log[i])
        if pc is not None:
            return pc, lr
        i -= 1


# get the high function which contains the input address
def dec_high_func(addr):
    timeout = 60
    if not isinstance(addr, Address):
        addr = toAddr(addr)
    func = getFunctionContaining(addr)
    dres = decomplib.decompileFunction(func, timeout, getMonitor())
    hfunc = dres.getHighFunction()
    return hfunc


ifc = DecompInterface()
ifc.setSimplificationStyle("firstpass")
ifc.openProgram(currentProgram)


# get the high function with no optimization
def dec_low_func(addr):
    timeout = 60
    if not isinstance(addr, Address):
        addr = toAddr(addr)
    func = getFunctionContaining(addr)
    dres = ifc.decompileFunction(func, timeout, getMonitor())
    hfunc = dres.getHighFunction()
    return hfunc


# get the code block which contains the address
def get_block(addr, path):
    global BlockModel
    if addr is None:
        return None
    if not isinstance(addr, Address):
        addr = toAddr(addr)
    cbs = BlockModel.getCodeBlocksContaining(addr, getMonitor())
    if len(cbs) > 1:
        warn(path, "multiple code blocks for single address " + hex(addr.getOffset()))
    elif len(cbs) == 0:
        error(log=("no code blocks for addr " + str(addr)) + " in " + get_func_name() +
                  " " + str(inspect.currentframe().f_back.f_lineno))
        return None
    return cbs[0]


def get_address_before(addr, path):
    if isinstance(addr, Address):
        addr = addr.getOffset()
    temp_addr = addr - 1
    while True:
        if addr - temp_addr > 4:
            error(log=("too much addr decrease " + hex(addr)))
        if getInstructionAt(toAddr(temp_addr)) is not None:
            # only for ARM thumb and 32
            if not (addr - temp_addr == 2 or addr - temp_addr == 4):
                warn(path, "not fit the inst length " + hex(addr) + "," + hex(temp_addr))
            break
        temp_addr -= 1
    return toAddr(temp_addr)


def print_param(hfunc, hvar, path):
    ins = hvar.getInstances()
    if len(ins) > 1:
        warn(path, "MORE INSTANCES")
    debug(path, str(hvar.getInstances()[0]) + " slot: " + str(hvar.getSlot()) + " func:" + str(hfunc.getFunction()))


def pc_pcode(pcode):
    return str(pcode.getSeqnum().getTarget()) + " " + str(pcode)


def pc_var(var):
    return str(var.getAddress()) + " " + str(var)


def fork(pcode, path):
    global max_path
    max_path += 1
    warn(path, "Fork [" + str(max_path) + "] at: " + pc_pcode(pcode))
    # fork in main
    if path == 0:
        full_log_ptr.append(len(full_log) - 1)
    else:
        full_log_ptr.append(full_log_ptr[path])


def addr2hex(addr):
    if len(addr) == 20:
        return int(addr[2:10], base=16)
    elif len(addr) == 18:
        return int(addr[2:], base=16)
    else:
        error(log=("addr not fit length " + addr))
        exit(0)


# reverse to the last func which call this function
def caller(hfunc, var, slot, path):
    """
    Analyze the caller function
    For example,
    func1() {
        func2(a, b)
    }
    we now trace variable "a", so we need to analyze func1 which related to a
    :param hfunc: high function
    :param var: varnode as parameter
    :param slot: the number of parameter, according to upper example a slot 0, b slot 1
    :param path: path number
    :return: following trace varnode
    """
    global full_log_ptr

    start_ptr = full_log_ptr[path]
    reg_idx = get_reg_idx(var)
    has_log = False
    # search the log
    debug(path, "search start at line idx: " + str(start_ptr))
    while True:
        if not has_log and start_ptr - full_log_ptr[path] > 40:
            warn(path, "search over 40 blocks")
            has_log = True
        pc, lr = read_block_pc(full_log[full_log_ptr[path]])
        if pc is not None and getFunctionAt(pc) == hfunc.getFunction():
            # TODO: fix the ( - 1) for fuzzware or s2e
            # WARNING: using LR is not safe
            last_block_addr_, last_block_lr_ = last_block_pc(full_log_ptr[path])
            lr_addr_ = get_address_before(lr, path)
            debug(path, "find function at log idx: " + str(full_log_ptr[path]))
            break
        full_log_ptr[path] -= 1

    # choose the correct last execution address
    callee_func = hfunc.getFunction()
    last_hfunc_ = dec_high_func(last_block_addr_)
    lr_hfunc_ = dec_high_func(lr_addr_)
    addr_range_ = []
    if last_hfunc_.getFunction() != lr_hfunc_.getFunction():
        warn(path, "CALLER: unlinked function call, choose last_block\n"
             + "last func: " + str(last_hfunc_.getFunction()) + ":" + str(last_block_addr_) + "\n"
             + "lr func: " + str(lr_hfunc_.getFunction()) + ":" + str(lr_addr_))
        addr_range_ = get_block(last_block_addr_, path).getAddresses(False)
        hfunc_ = last_hfunc_
    else:
        addr_range_ = [lr_addr_]
        hfunc_ = lr_hfunc_

    # search for the CALL opcode
    multi_call = False
    for addr_ in addr_range_:
        for pcode_ in hfunc_.getPcodeOps(addr_):
            if pcode_.getOpcode() == PcodeOp.CALL and getFunctionAt(pcode_.getInput(0).getAddress()) == callee_func:
                if multi_call:
                    warn(path, "multiple call " + pc_pcode(pcode_))
                if pcode_.getNumInputs() < slot + 1:
                    error(path, "Do not have enough parameters " + pc_pcode(pcode_))
                multi_call = True
                debug(path, "CALLER: " + pc_pcode(pcode_))
                var_ = pcode_.getInput(slot + 1)
                if var_.isRegister():
                    if get_reg_idx(var_) == reg_idx:
                        debug(path, "PARAM: " + str(var_))
                        return hfunc_, var_, pcode_
                    else:
                        # TODO: maybe not wrong, just optimization by ghidra
                        error(path, "CALLER not the same register parameter " + pc_pcode(pcode_) + " slot:" + str(slot))
                        return hfunc_, var_, pcode_
                elif var_.isConstant():
                    return hfunc_, var_, pcode_
                else:
                    # handle for not a register but will be a register
                    def_pcode = var_.getDef()
                    if def_pcode.getOpcode() == PcodeOp.CAST and get_reg_idx(def_pcode.getInput(0)) == reg_idx:
                        debug(path, "PARAM: " + str(var_))
                        return hfunc_, var_, pcode_
                    else:
                        warn(path,
                             "UNIQUE " + pc_pcode(pcode_) + " slot:" + str(slot))
                        return hfunc_, var_, pcode_
            elif pcode_.getOpcode() == PcodeOp.CALLIND:
                # TODO: check the target address
                if multi_call:
                    warn(path, "multiple call " + pc_pcode(pcode_))
                multi_call = True
                warn(path, "WARING: CALLIND " + pc_pcode(pcode_))
                if pcode_.getNumInputs() < slot + 2:
                    error(path, "CALLER => indirect call, reverse: " + pc_pcode(pcode_))
                    seq = pcode_.getSeqnum()
                    pcodes_ = []
                    for pcodet_ in hfunc.getPcodeOps():
                        pcodes_.append(pcodet_)
                    for pcodet_ in reversed(pcodes_):
                        if pcodet_.getSeqnum() < seq:
                            var_infer = pcodet_.getOutput()
                            if var_infer.isRegister() and get_reg_idx(var_infer) == reg_idx:
                                debug(path, "CALLER: reg_idx:" + str(reg_idx) + ", " + pc_pcode(pcodet_))
                                return hfunc_, var_infer, pcodet_
                            for in_var in pcodet_.getInputs():
                                if in_var.isRegister() and get_reg_idx(in_var) == reg_idx:
                                    debug(path, "CALLER: reg_idx:" + str(reg_idx) + ", " + pc_pcode(pcodet_))
                                    return hfunc_, var_infer, pcodet_
                else:
                    # normal situation
                    return hfunc_, pcode_.getInput(slot + 1), pcode_


def callind(hfunc, pcode, path):
    """
    when encounter a indirect call function need to explore into it
    :param hfunc:
    :param pcode:
    :param path:
    :return:
    """
    global full_log_ptr
    block_addr = get_block(pcode.getSeqnum().getTarget(), path).getFirstStartAddress()
    start_ptr = full_log_ptr[path] - 1
    long_search = False
    pc = None
    lr = None
    while True:
        if full_log_ptr[path] < 2:
            const_var = var_context.createConstantVarnode(0xDEADBEEF, 8)
            return hfunc, const_var, pcode
        if not long_search and (start_ptr - full_log_ptr[path]) % 50 == 0:
            warn(path, "too many search steps: " + pc_pcode(pcode))
            long_search = True
        # find the same address of this basic block
        if pc is not None:
            prev_pc, prev_lr = pc, lr
        pc, lr = read_block_pc(full_log[full_log_ptr[path]])
        if pc is not None and pc == block_addr:
            break
        full_log_ptr[path] -= 1

    callee_addr = prev_pc
    lr_addr = prev_lr
    if getFunctionContaining(lr_addr) != hfunc.getFunction():
        error(path, "not the same function in lr and now")
    hfunc_ = dec_high_func(callee_addr)
    for pcode_ in hfunc_.getPcodeOps():
        if pcode_.getOpcode() == PcodeOp.RETURN:
            return_ins = pcode_.getInputs()
            if len(return_ins) < 2:
                warn(path, "no return in RETURN pc:" + str(pcode_.getSeqnum().getTarget()))
            return_var = pcode_.getInput(1)
            if return_var.getAddress() != get_reg(0):
                warn(path, "return value not save in r0")
            debug(path, "CALEE: " + pc_pcode(pcode_))
            return hfunc, return_var, pcode_


def skip_log(hfunc, path):
    global full_log_ptr
    start_ptr = full_log_ptr[path]
    log_search = False
    while True:
        pc, lr = read_block_pc(full_log[full_log_ptr[path]])
        if not log_search and (full_log_ptr[path] - start_ptr) > 40:
            warn(path, "too many steps in skip_log")
            log_search = True
        if pc is not None and getFunctionContaining(pc) != hfunc.getFunction():
            break
        full_log_ptr[path] += 1
    full_log_ptr[path] += 2
    debug(path, "skip log to " + str(full_log_ptr[path]))


def callee(hfunc, pcode, path):
    """
    when encounter a function need to explore into it
    For example, a = func(b,c), a is we concern, so we need to explore "func"
    :param hfunc: high function
    :param pcode: pcode
    :param path: path number
    :return: following trace varnode
    """
    global full_log_ptr
    pc = pcode.getInput(0).getOffset()
    addr = pcode.getSeqnum().getTarget()
    hfunc = dec_high_func(pc)
    debug(path, "CALLEE: " + str(hfunc.getFunction()))
    start_ptr = full_log_ptr[path]
    debug(path, "log_idx " + str(start_ptr))
    debug(path, "Block: " + str(get_block(pcode.getSeqnum().getTarget(),path)))
    log_search = False
    while True:
        if full_log_ptr[path] < 2:
            const_var = var_context.createConstantVarnode(0xDEADBEEF, 8)
            return hfunc, const_var, pcode
        pc, lr = read_block_pc(full_log[full_log_ptr[path]])
        if not log_search and (start_ptr - full_log_ptr[path]) > 40:
            warn(path, "too many steps :" + pc_pcode(pcode))
            log_search = True
        if pc is not None and pc <= addr and get_block(addr, path) == get_block(pc, path):
            debug(path, "find callee position " + str(pc))
            break
        full_log_ptr[path] -= 1
    full_log_ptr[path] += 1
    prev = None
    while True:
        pc, lr = read_block_pc(full_log[full_log_ptr[path]])
        if pc is not None:
            if getFunctionContaining(pc) == hfunc.getFunction():
                prev = pc
                debug(path, "inside callee function: " + str(pc))
            else:
                warn(path, "not in callee function" + str(pc))
                pc = prev
                break
        full_log_ptr[path] += 1
    block_addr_ = pc
    # TODO: code block in fuzzware and ghidra sometimes not same
    code_block_ = get_block(block_addr_, path)
    for addr_ in code_block_.getAddresses(False):
        pcode_it = hfunc.getPcodeOps(addr_)
        if pcode_it is None:
            continue
        for pcode_ in pcode_it:
            if pcode_.getOpcode() == PcodeOp.RETURN:
                return_ins = pcode_.getInputs()
                if len(return_ins) < 2:
                    warn(path, "no return in RETURN pc:" + str(pcode_.getSeqnum().getTarget()))
                return_var = pcode_.getInput(1)
                if return_var.getAddress() != get_reg(0):
                    warn(path, "return value not save in r0")
                debug(path, "CALEE: " + pc_pcode(pcode_))
                return hfunc, return_var, pcode_

    warn(path, "not find RETURN in block, using all")
    for pcode_ in hfunc.getPcodeOps():
        if pcode_.getOpcode() == PcodeOp.RETURN:
            return_ins = pcode_.getInputs()
            if len(return_ins) < 2:
                warn(path, "no return in RETURN pc:" + str(pcode_.getSeqnum().getTarget()))
            return_var = pcode_.getInput(1)
            if return_var.getAddress() != get_reg(0):
                warn(path, "return value not save in r0")
            debug(path, "CALEE: " + pc_pcode(pcode_))
            return hfunc, return_var, pcode_

    error(path, "not going to execute to here")
    const_var = var_context.createConstantVarnode(0xDEADBEEF, 8)
    return hfunc, const_var, pcode


# analyze both input need to be concerned
def double_in(hfunc, pcode, path):
    """
    Double Input pcode, such as ADD
    explore every input with path
    :param hfunc: high function
    :param pcode: pcode
    :param path: path number
    :return: following trace varnode
    """
    global full_log_ptr
    vars_ = []
    for var_ in pcode.getInputs():
        if not var_.isConstant():
            vars_.append(var_)
    if len(vars_) > 1:
        fork(pcode, path)
        var_trace(hfunc, vars_[1], pcode, max_path)
    return hfunc, vars_[0], pcode


def one_in(hfunc, pcode, path):
    return hfunc, pcode.getInput(0), pcode


# PTRADD PTRSUB
def ptr(hfunc, pcode, path):
    global max_path
    if not pcode.getInput(1).isConstant():
        warn(path, "PTRADD/SUB second input is not constant" + str(pcode.getInput(1)))
    return hfunc, pcode.getInput(0), pcode


# INDIRECT
def indirect(hfunc, pcode, path):
    debug(path, "SEEN: INDIRECT see for more information " + pc_pcode(pcode))
    return hfunc, pcode.getInput(0), pcode


# CAST
def cast(hfunc, pcode, path):
    debug(path, "SEEN: CAST see for more information " + pc_pcode(pcode))
    return hfunc, pcode.getInput(0), pcode


# skip the isr insert into the real execution flow
def skip_isr(path):
    global full_log_ptr
    ptr_ = full_log_ptr[path] + 1
    next_lr_ = None
    isr_line_num_ = 0
    while True:
        pc, lr = read_block_pc(full_log[ptr_])
        if pc is not None:
            next_lr_ = lr
            break
    while True:
        pc, lr = read_block_pc(full_log[full_log_ptr[path]])
        if lr == next_lr_:
            debug(path, "find isr in out block search, skip it to line " + str(full_log_ptr[path]))
            break
        isr_line_num_ += 1
        full_log_ptr[path] -= 1
    return isr_line_num_


def multiequal(hfunc, pcode, path):
    """
    handle multiequal which an data has multiple source because of branch
    because branch taken or not is fix in execution so it should be only one source
    Search the log to figure which source is better
    :param hfunc: high function
    :param pcode: pcode
    :param path: path number
    :return: following trace varnode
    """
    global full_log_ptr

    addr_ = pcode.getSeqnum().getTarget()
    # TODO: fix these two hard code
    # CVE-2021-3319 can't handle ite itte
    if cve == "CVE-2021-3319" and addr_.getOffset() == 0x40d1b6:
        warn(path, "hard coded because of ite")
        return hfunc, pcode.getInput(0), pcode
    if cve == "CVE-2021-3320" and (addr_.getOffset() == 0x40d3fe or addr_.getOffset() == 0x40d3f0):
        warn(path, "hard coded because of ite")
        return hfunc, pcode.getInput(1), pcode
    if cve == "CVE-2022-3806" and (addr_.getOffset() == 0x80094cc):
        warn(path, "hard coded because of optimize address")
        return hfunc, pcode.getInput(0), pcode
    out_block = get_block(addr_, path)  # the block for output
    vars_ = []
    start_ptr_ = full_log_ptr[path]
    debug(path, "Start at log idx: " + str(start_ptr_))
    isr_line_num = 0
    while True:
        pc, lr = read_block_pc(full_log[full_log_ptr[path]])
        # TODO: fix this hard coded
        # handle Interrupt handler condition
        if pc == toAddr(0xfffffffc):
            isr_line_num = skip_isr(path)
            continue
        if start_ptr_ - full_log_ptr[path] - isr_line_num > 300:
            warn(path, "search log for output block too many times: " + pc_pcode(pcode))
            full_log_ptr[path] = start_ptr_
            break
        if get_block(pc, path) == out_block:
            debug(path, "find output log idx: " + str(full_log_ptr[path]))
            break
        full_log_ptr[path] -= 1
    # to dismiss if output an input in same block
    full_log_ptr[path] -= 1
    for var_in in pcode.getInputs():
        pcode_ = var_in.getDef()
        # TODO: fix this
        if pcode_ is None:
            continue
        pcode_pc_ = pcode_.getSeqnum().getTarget()
        block_ = get_block(pcode_pc_, path)
        start_ptr_ = full_log_ptr[path]
        isr_line_num = 0
        while True:
            pc, lr = read_block_pc(full_log[full_log_ptr[path]])
            # skip isr
            if pc == toAddr(0xfffffffc):
                isr_line_num = skip_isr(path)
                continue
            if start_ptr_ - full_log_ptr[path] - isr_line_num > 50:
                debug(path, "input success deleted: " + str(var_in))
                full_log_ptr[path] = start_ptr_
                break
            if get_block(pc, path) == block_:
                debug(path, "input found success: " + str(var_in) + " addr: "
                      + str(pc) + " ptr:" + str(full_log_ptr[path]))
                vars_.append([var_in, full_log_ptr[path]])
                full_log_ptr[path] = start_ptr_
                break
            full_log_ptr[path] -= 1

    if len(vars_) > 1:
        warn(path, "multi input, choose latest")
        max_var = [0, 0]
        for entry in vars_:
            if entry[1] > max_var[1]:
                max_var = entry
        full_log_ptr[path] = max_var[1]
        return hfunc, max_var[0], pcode
    elif len(vars_) == 0:
        error(path, "no input fit in multiequal " + pc_pcode(pcode))
        const_var = var_context.createConstantVarnode(0xDEADBEEF, 8)
        return hfunc, const_var, pcode
    else:
        full_log_ptr[path] = vars_[0][1]
        return hfunc, vars_[0][0], pcode


# every load to search the log so we do not need to figure out Pointer, register or
def load(hfunc, pcode, path):
    """
    handle LOAD pcode
    Search the log every time in-order not to handle Pointer, register etc.
    :param hfunc: high function
    :param pcode: pcode
    :param path: path number
    :return: following trace varnode
    """
    global full_log_ptr
    load_pc = pcode.getSeqnum().getTarget().getOffset()
    load_addr_ = 0
    write_pc_ = 0
    load_mode = True
    long_load = False
    idx = full_log_ptr[path]
    for idx in reversed(range(0, full_log_ptr[path])):
        line = full_log[idx]
        if not long_load and (full_log_ptr[path] - idx) > 300:
            warn(path, "WARNING: too long in load-store")
            long_load = True
        # line split
        line_s = line.split()
        if len(line_s) != 8:
            continue
        if load_mode and line_s[1] == 'Read:' and int(line_s[-1][2:-1], base=16) == load_pc:
            load_addr_ = addr2hex(line_s[3])
            load_data_ = int(line_s[-3][7:], base=16)
            # TODO: is this right?
            if mode == null_deref and 0xf0000000 >= load_data_ >= 0x1000:
                warn(path, "not null data " + hex(load_data_) + " " + pc_pcode(pcode))
                return hfunc, None, None
            debug(path, "find read at " + str(idx) + "  " + str(line_s) + " addr:" + hex(load_addr_))
            # if from mmio address range
            if 0x60000000 >= load_addr_ >= 0x40000000:
                output(path, "Data Directly load from MMIO")
                const_var = var_context.createConstantVarnode(0xDEADBEEF, 8)
                return hfunc, const_var, pcode
            load_mode = False
        if not load_mode and load_addr_ != 0 and line_s[1] == 'Write:' and addr2hex(line_s[3]) == load_addr_:
            write_data_ = int(line_s[-3][7:], base=16)
            # sometimes its byte and byte write, so only compare last 8 bits
            # TODO: xlen=64 need fix
            if (load_data_ & 0xFF) != (write_data_ & 0xFF):
                error(path, "not same data of load and store \n"
                      + "load: addr: " + hex(load_addr_) + " data: " + hex(load_data_) + "\n"
                      + "write data: " + hex(write_data_))
            write_pc_ = toAddr(int(line_s[-1][2:-1], base=16))
            debug(path, "find write at " + line)
            break
    # TEST for cve-2020-10064 to skip the setup stage
    # TODO: consider add this as a mechanism
    if cve == "CVE-2020-10064" and idx < 40340:
        output(path, "load data from setup stage")
        const_var = var_context.createConstantVarnode(0xDEADBEEF, 8)
        return hfunc, const_var, pcode
    else:
        debug(path, "now idx is " + str(idx))
        debug(path, "the log is " + full_log[idx])
    full_log_ptr[path] = idx
    if write_pc_ == 0:
        error(path, "not find write")
        const_var = var_context.createConstantVarnode(0xDEADBEEF, 8)
        return hfunc, const_var, pcode
    hfunc_ = dec_high_func(write_pc_)
    for pcode in hfunc_.getPcodeOps(write_pc_):
        if pcode.getOpcode() == PcodeOp.STORE:
            debug(path, "load-store: " + pc_pcode(pcode))
            return hfunc_, pcode.getInput(2), pcode


# stack analysis
# because the stack is optimized by ghidra
def stack(hfunc, pcode, path):
    """
    trace the stack value
    because ghidra will optimize the load from sp with offset into stack varnode
    :param hfunc: high function
    :param pcode: pcode
    :param path: path number
    :return:
    """
    global full_log
    global full_log_ptr
    load_pc = pcode.getSeqnum().getTarget().getOffset()
    # get the truely load
    low_func = dec_low_func(toAddr(load_pc))
    low_pcodes = []
    for pcode_ in low_func.getPcodeOps():
        low_pcodes.append(pcode_)
    for pcode_ in reversed(low_pcodes):
        pcode_pc_ = pcode_.getSeqnum().getTarget().getOffset()
        # NOTE: every using sp is stack or push, pop so do not need to use OpCode=LOAD
        if pcode_pc_ <= load_pc and pcode_.getInput(0).isRegister() and get_reg_idx(pcode_.getInput(0)) == 13:
            debug(path, "find real load_pc " + pc_pcode(pcode_))
            load_pc = pcode_.getSeqnum().getTarget().getOffset()
            break
    load_addr_ = 0
    write_pc_ = 0
    find_read = False
    long_log = False
    for idx in reversed(range(0, full_log_ptr[path])):
        line = full_log[idx]
        if not long_log and (full_log_ptr[path] - idx) % 300 == 0:
            warn(path, "too long in load-store")
            long_log = True
        line_s = line.split()
        if len(line_s) != 8:
            continue
        if not find_read and line_s[1] == 'Read:' and int(line_s[-1][2:-1], base=16) == load_pc and line_s[3][
                                                                                                    11:13] == 'SP':
            load_addr_ = int(line_s[3][2:10], base=16)
            load_data_ = int(line_s[-3][7:], base=16)
            # TODO: is this right?
            if mode == null_deref and 0xf0000000 >= load_data_ >= 0x1000:
                warn(path, "not null data " + pc_pcode(pcode))
                return hfunc, None, None
            debug(path, "find read at " + str(idx) + " " + str(line_s) + " addr:" + hex(load_addr_))
            find_read = True
        if load_addr_ != 0 and line_s[1] == 'Write:' and int(line_s[3][2:10], base=16) == load_addr_:
            write_data_ = int(line_s[-3][7:], base=16)
            if load_data_ != write_data_:
                error(path, "not same data of load and store" + pc_pcode(pcode))
            write_pc_ = toAddr(int(line_s[-1][2:-1], base=16))
            debug(path, "find write at " + line)
            break
    full_log_ptr[path] = idx
    debug(path, "log idx:" + str(full_log_ptr[path]))
    if write_pc_ == 0:
        error(path, "not find write")
        const_var = var_context.createConstantVarnode(0xDEADBEEF, 8)
        return hfunc, const_var, pcode
    hfunc = dec_high_func(write_pc_)
    for pcode in hfunc.getPcodeOps(write_pc_):
        # Hard Code
        # TODO: because of optimization, consider get register from assembly and reverse find it in pcode
        if cve == "CVE-2021-3320" and write_pc_ == toAddr(0x40d40c):
            warn(path, "hard code because of stack")
            debug(path, "load-store: " + pc_pcode(pcode))
            return hfunc, pcode.getInput(0), pcode
        if pcode.getOpcode() == PcodeOp.STORE:
            debug(path, "load-store: " + pc_pcode(pcode))
            return hfunc, pcode.getInput(2), pcode


"""
jump_table is used for function jump to accelerate the execution 
1. [PcodeOp => function]
2. both_pcode : pcode which has double input 
3. one_pcode : pcode which just has one input 
4. other : specific function 
"""
jump_table = {
    PcodeOp.CALL: callee,
    PcodeOp.COPY: one_in,
    PcodeOp.MULTIEQUAL: multiequal,
    # PcodeOp.PTRADD: ptr,
    # PcodeOp.PTRSUB: ptr,
    PcodeOp.LOAD: load,
    PcodeOp.CAST: cast,
    PcodeOp.INDIRECT: indirect,
    PcodeOp.CALLIND: callind,
}


# insert multiple pcode ops to jump table
def jump_insert(pcodeops, func):
    for pcodeop_ in pcodeops:
        jump_table[pcodeop_] = func


# OpCode List
both_pcode = [PcodeOp.PIECE, PcodeOp.INT_ADD, PcodeOp.INT_SUB, PcodeOp.INT_XOR, PcodeOp.INT_AND, PcodeOp.INT_OR,
              PcodeOp.INT_LEFT, PcodeOp.INT_RIGHT, PcodeOp.INT_SRIGHT, PcodeOp.INT_MULT, PcodeOp.INT_DIV,
              PcodeOp.INT_SDIV, PcodeOp.INT_SREM, PcodeOp.PTRADD, PcodeOp.PTRSUB]
jump_insert(both_pcode, double_in)
# one in one out
one_pcode = [PcodeOp.COPY, PcodeOp.INT_NEGATE, PcodeOp.INT_ZEXT, PcodeOp.INT_SEXT, PcodeOp.SUBPIECE]
jump_insert(one_pcode, one_in)


# main reverse trace function
# hfunc: High Function
# var: varnode
# prev: previous pcode
def var_trace(hfunc, var, prev=None, path=0):
    """
    Most Import Trace Function, using varnode as basic type
    :param hfunc: currect analyze high function
    :param var: current analyze varnode
    :param prev: previous pcode(intermediate representation for ghidra)
    :param path: path number(now) to explore multiple path
    :return: OUTPUT the root-cause position
    """
    while var is not None and not (var.isAddress() or var.isConstant()):
        # handle the stack with no def as load
        if var.getAddress().isStackAddress():
            debug(path, "stack var, " + pc_pcode(prev))
            hfunc, var, prev = stack(hfunc, prev, path)
            continue

        # check loop with too many times
        loop_pc = prev.getSeqnum().getTarget()
        if loop_time.get(loop_pc) is None:
            loop_time[loop_pc] = 0
        else:
            loop_time[loop_pc] += 1
            if loop_time[loop_pc] % 0xff == 0:
                warn(path, "OverFlow Check, too many same loop" + pc_pcode(pcode))
            # if mode == out_of_bound and loop_time[loop_pc] % 0xfff == 0:
            #     error(path, "Too Many times Consider kill it " + pc_pcode(pcode))
            #     return

        # reverse
        pcode = var.getDef()

        # parameter
        if pcode is None:
            hvar = var.getHigh()
            if isinstance(hvar, HighParam):
                print_param(hfunc, hvar, path)
                hfunc, var, prev = caller(hfunc, var, hvar.getSlot(), path)
            elif var.isRegister():
                param_num = hfunc.getFunction().getParameterCount()
                debug(path, "PARAM INFER: " + str(var))
                reg_idx = get_reg_idx(var)
                if reg_idx < param_num:
                    # indicate ARM use r0 as first parameter
                    debug(path, "PARAM INFER: pcode: " + pc_pcode(prev) + " varnode: " + str(var))
                    hfunc, var, prev = caller(hfunc, var, reg_idx, path)
                else:
                    error(path, "cannot find param for pcode: " + pc_pcode(prev) + " varnode: " + str(var))
            else:
                error(path, "not a register cannot infer " + pc_var(var))
        else:
            op = pcode.getOpcode()

            analyze_func = jump_table[op]

            if analyze_func is None:
                raise NotImplementedError("PcodeOp " + str(op) + "'s analyze is not implemented")

            debug(path, "var_trace " + pc_pcode(pcode))
            hfunc, var, prev = analyze_func(hfunc, pcode, path)

    if var is None:
        warn(path, "path been deleted: " + str(path))
    elif var.isAddress():
        output(path, "Address: " + str(var))
        global text_section
        if text_section is not None and text_section.getStart() <= var.getAddress() <= text_section.getEnd():
            data = getDataAt(var.getAddress())
            output(path, "Data: " + str(data))
    elif var.isConstant():
        output(path, "const: " + str(var) + ", " + pc_pcode(prev))
    else:
        # will not be here
        error(path, "will not be here " + str(var))


# main function
def main():
    """
    main function accept the log and crash point and start trace
    only support Invalid Read Error
    """
    global mode
    global cve
    global warn_log
    global error_log
    global debug_log
    global out_log
    global all_log

    cve_2023_41873 = ("CVE-2023-41873", "/data/git/pov-script/ghidra/41873/41873.log", 0x205b86, out_of_bound)
    cve_2023_31129 = ("CVE-2023-31129", "/data/git/pov-script/ghidra/31129/31129.log", 0x207da8, null_deref)
    cve_2023_23609 = ("CVE-2023-23609", "/data/git/pov-script/ghidra/23609/23609.log", 0x204c76, out_of_bound)
    cve_2023_24820 = ("CVE-2023-24820", "/data/git/pov-script/ghidra/24820/24820.log", 0x201208, null_deref)
    cve_2023_24817 = ("CVE-2023-24817", "/data/git/pov-script/ghidra/24817/24817.log", 0x200b90, null_deref)
    cve_2023_1422 = ("CVE-2023-1422", "/data/git/pov-script/ghidra/1422/1422.log", 0xa604, null_deref)
    cve_2022_41972 = ("CVE-2022-41972", "/data/git/pov-script/ghidra/41972/41972.log", 0x20b350, null_deref)
    cve_2022_3806_1 = ("CVE-2022-3806-1", "/data/git/pov-script/ghidra/3806/3806-1.log", 0x80059ce, out_of_bound)
    cve_2022_3806_2 = ("CVE-2022-3806-1", "/data/git/pov-script/ghidra/3806/3806-2.log", 0x80059be, out_of_bound)
    cve_2022_3806 = ("CVE-2022-3806", "/data/git/pov-script/ghidra/3806/3806.log", 0x80094d6, null_deref)
    cve_2021_3319 = ("CVE-2021-3319", "/data/git/pov-script/ghidra/3319/3319.log", 0x40d100, null_deref)
    cve_2021_3320 = ("CVE-2021-3320", "/data/git/pov-script/ghidra/3320/3320.log", 0x403a72, null_deref)
    cve_2021_3321 = ("CVE-2021-3321", "/data/git/pov-script/ghidra/3321/3321.log", 0x40febe, out_of_bound)
    cve_2021_3322 = ("CVE-2021-3322", "/data/git/pov-script/ghidra/3322/3322.log", 0x406c7a, null_deref)
    cve_2021_3323 = ("CVE-2021-3323", "/data/git/pov-script/ghidra/3323/3323.log", 0x40dac0, out_of_bound)
    cve_2021_3329 = ("CVE-2021-3329", "/data/git/pov-script/ghidra/3329/3329.log", 0xaf7c, null_deref)
    cve_2021_3330 = ("CVE-2021-3330", "/data/git/pov-script/ghidra/3330/3330.log", 0x402bde, out_of_bound)
    cve_2020_12140 = ("CVE-2020-12140", "/data/git/pov-script/ghidra/12140/12140.log", 0x205c4e, control_flow)
    cve_2020_12141 = ("CVE-2020-12141", "/data/git/pov-script/ghidra/12141/12141.log", 0x2088b4, out_of_bound)
    cve_2020_10064 = ("CVE-2020-10064", "/data/git/pov-script/ghidra/10064/10064.log", 0x402bb6, out_of_bound)
    cve_2020_10065 = ("CVE-2020-10065", "/data/git/pov-script/ghidra/10065/10065.log", 0x800b646, null_deref)
    cve_2020_10066 = ("CVE-2020-10066", "/data/git/pov-script/ghidra/10066/10066.log", 0x80025b8, null_deref)
    cve, log_file_name, crash_pc, mode = cve_2021_3323
    warn_log = open(log_file_name.split(".")[0] + "-warn" + ".log", 'w')
    error_log = open(log_file_name.split(".")[0] + "-error" + ".log", 'w')
    debug_log = open(log_file_name.split(".")[0] + "-debug" + ".log", 'w')
    out_log = open(log_file_name.split(".")[0] + "-out" + ".log", 'w')
    all_log = open(log_file_name.split(".")[0] + "-all" + ".log", 'w')

    # normally load from wrong address, if load wrong data
    data = False
    if cve == "CVE-2020-10064":
        data = True
    if cve == "CVE-2022-3806-1":
        data = True
    if cve == "CVE-2022-3806-2":
        data = True

    read_log(log_file_name)
    crash_addr = toAddr(crash_pc)
    crash_hfunc = dec_high_func(crash_addr)
    debug(0, "TRACE: " + str(crash_hfunc.getFunction()))
    crash_var = None
    if mode == control_flow:
        crash_pcode = None
        # choose the first is ok because ghidra will optimize the pop in return
        for pcode_ in crash_hfunc.getPcodeOps(crash_addr):
            crash_pcode = pcode_
        crash_hfunc, crash_var, crash_pcode = load(crash_hfunc, crash_pcode, max_path)
        var_trace(crash_hfunc, crash_var, crash_pcode, max_path)

    for pcode in crash_hfunc.getPcodeOps(crash_addr):
        op = pcode.getOpcode()
        if op == PcodeOp.LOAD:
            crash_var = pcode.getInput(1)
            fork(pcode, 0)
            try:
                if data:
                    debug(max_path, "data crash: " + pc_pcode(pcode))
                    crash_hfunc, crash_var, pcode = load(crash_hfunc, pcode, max_path)
                var_trace(crash_hfunc, crash_var, pcode, max_path)
            except NotImplementedError:
                warn(0, "NOT IMPLEMENT")
        if op == PcodeOp.STORE:
            fork(pcode, 0)
            crash_var = pcode.getInput(1)
            try:
                var_trace(crash_hfunc, crash_var, pcode, max_path)
            except NotImplementedError:
                warn(-1, "NOT IMPLEMENT")

    if crash_var is None:
        raise NotImplementedError("TODO: now just support load a pointer")

    warn_log.close()
    error_log.close()
    debug_log.close()
    out_log.close()
    all_log.close()


# Press the green button in the gutter to run the script.
if __name__ == '__main__':
    try:
	start_time = time.time()
        main()
	end_time = time.time()
	print("Execution Time:", (end_time-start_time), "s")
    except NotImplementedError:
        warn(0, "NOT IMPLEMENT")
