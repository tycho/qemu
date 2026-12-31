if not have_windows_user
   subdir_done()
endif

windows_user_ss = ss.source_set()

windows_user_ss.add(files(
  'cache.c',
  'cache-files.c',
  'cache-store.c',
  'engine.c',
  'env.c',
  'exec.c',
  'fault.c',
  'memory.c',
  'runtime.c',
  'thread.c',
  'track.c',
  'volmeta.c',
  'wcstore.c',
  'runtime/crt.c',
  'runtime/glib.c',
  'runtime/heap.c',
  'runtime/kernel32.c',
  'runtime/libc.c',
  'runtime/random.c',
))
# The WOW64 interface for i386; ntdll's ARM64EC interface for x86_64.
windows_user_ss.add(when: 'TARGET_X86_64',
                    if_true: files('arm64ec.c', 'arm64ec-gate.c', 'arm64ec.S',
                                   'context-amd64.c', 'direct-asm.S',
                                   'runtime/emutls.c', 'runtime/setjmp-ec.S',
                                   'test-ec.c', 'test-ec.S', 'test-tp.c'),
                    if_false: files('context-wow64.c', 'direct-asm32.S', 'test.c',
                                    'wow64.c'))
# The direct engine (x-direct), in both modules.
windows_user_ss.add(files('direct.c', 'imgfile.c', 'imgmaker.c', 'unitrec.c'))

# rpmalloc, with its own configuration and its own code's warnings.
# Functions and lines alone in its debug information: CodeView can't
# describe its thread-local variable where those are emulated.
rpmalloc = static_library('rpmalloc', files('runtime/rpmalloc/rpmalloc.c'),
                          c_args: ['-DENABLE_OVERRIDE=0',
                                   '-DENABLE_DYNAMIC_LINK=0',
                                   '-DENABLE_STATISTICS=0',
                                   '-DENABLE_DECOMMIT=1',
                                   '-DENABLE_LARGE_PAGES=0',
                                   '-DENABLE_ASSERTS=0',
                                   '-DRPMALLOC_FIRST_CLASS_HEAPS=1',
                                   '-gline-tables-only',
                                   '-fms-extensions', '-w'],
                          build_by_default: false)
windows_user_ss.add(declare_dependency(link_whole: rpmalloc))

# The C functions ntdll exports, which mingw-w64's import library leaves
# out.
ntdll_crt = custom_target('ntdll_crt',
                          input: files('runtime/ntdll-crt.def'),
                          output: 'libntdll_crt.a',
                          command: [find_program('llvm-dlltool', required: true),
                                    '-m', host_arm64ec ? 'arm64ec' : 'arm64',
                                    '-d', '@INPUT@',
                                    '-l', '@OUTPUT@'])

# The module's native side has ntdll alone: no C runtime or start-up
# files, and calls to other DLLs only from code the linker drops (the
# import libraries resolve them, and --gc-sections removes them with that
# code).  The WOW64 module sits above 4 GiB, outside the guest's address
# space, at a fixed base: in a WOW64 process the loader relocates a
# dynamic-base DLL below it.  The x64 module shares the address space with
# the guest wherever it is.
#
# -Brepro: the header's timestamp, by which symbol servers and debuggers
# tell builds of a DLL apart, is a hash of its contents.  -pdbaltpath: the
# DLL names its PDB without the build machine's directory.
compiler_rt = run_command(cc.cmd_array() + ['-print-libgcc-file-name'],
                          check: true).stdout().strip()
windows_user_link_args = [
  '-nostdlib',
  '-Wl,--entry=DllMainCRTStartup',
  '-Wl,--gc-sections',
  '-Wl,-Xlink=-Brepro',
  '-Wl,-Xlink=-pdbaltpath:%_PDB%',
]
if not host_arm64ec
  windows_user_link_args += [
    '-Wl,--image-base=0x6a00000000',
    '-Wl,--no-dynamicbase',
  ]
endif
windows_user_link_args += [
  '-L' + meson.current_build_dir(), '-lntdll_crt',
  '-lntdll', compiler_rt, '-lmingwex',
  '-lkernel32', '-lws2_32', '-ladvapi32', '-lpathcch',
]
windows_user_link_depends = [ntdll_crt]
