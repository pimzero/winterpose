import random
import pathlib

'''Create test C files for winterpose.

The main goal is to test perfomance and generate test cases for the symbol
search algorithm.
'''

_MAX_ORIG_SYMS = 10000
_MAX_INJECTED_NEW_SYMS = 10000
_MAX_INJECTED_OLD_SYMS = 3000

def new_symname():
    ALPHABET = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'
    size = random.randint(1, 32)
    return ''.join(random.choice(ALPHABET) for i in range(size))

RESERVED = {
        'assert',
        'break',
        'case',
        'char',
        'const',
        'continue',
        'default',
        'do',
        'double',
        'else',
        'enum',
        'extern',
        'float',
        'for',
        'goto',
        'if',
        'int',
        'long',
        'main',
        'register',
        'return',
        'short',
        'signed',
        'sizeof',
        'static',
        'struct',
        'switch',
        'typedef',
        'union',
        'unsigned',
        'void',
        'volatile',
        'while',
}

orig_syms = { new_symname() for _ in range(_MAX_ORIG_SYMS) } - RESERVED

common_symbols = set(random.sample(sorted(orig_syms), k=_MAX_INJECTED_OLD_SYMS))

injected_syms = common_symbols | ({ new_symname() for _ in range(_MAX_INJECTED_NEW_SYMS) } - RESERVED)

orig = pathlib.Path('fuzz_orig.c')
inject = pathlib.Path('fuzz_inject.c')
test = pathlib.Path('fuzz_test.c')

orig.unlink(missing_ok=True)
inject.unlink(missing_ok=True)
test.unlink(missing_ok=True)

orig.write_text(  '\n'.join(f'int {s}(void) {{ return 0; }}' for s in orig_syms)     + '\n')
inject.write_text('\n'.join(f'int {s}(void) {{ return 1; }}' for s in injected_syms) + '\n')

test_str = '#include <assert.h>\n'

for s in orig_syms:
    test_str += f'extern int {s}(void);\n'

test_str += '\nint wmain(void)\n{\n'

for s in orig_syms:
    expected = 1 if s in injected_syms else 0
    test_str += f'\tassert({s}() == {expected});\n'

test_str += 'return 0;\n}\n'
test.write_text(test_str)
