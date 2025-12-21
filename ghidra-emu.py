from unicorn import *
from unicorn.x86_const import *

BASE_ADDRESS = 0x01000000
MEMORY_SIZE = 10 *1024 * 1024
STACK_SIZE = 0x8000


class EmuHelper:
    def __init__(
        self,
        base_addr = BASE_ADDRESS,
        mem_size = MEMORY_SIZE,
        stack_size = STACK_SIZE,
    ):
        mu = Uc(UC_ARCH_X86, UC_MODE_32)
        mu.mem_map(base_addr, mem_size)

        

