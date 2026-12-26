i386_ss.add(when: 'CONFIG_TCG', if_true: files(
  'access.c',
  'bpt_helper.c',
  'cc_helper.c',
  'excp_helper.c',
  'fpu_helper.c',
  'int_helper.c',
  'mem_helper.c',
  'misc_helper.c',
  'mpx_helper.c',
  'seg_helper.c',
  'tcg-cpu.c',
  'translate.c'), if_false: files('tcg-stub.c'))

if host_arch == 'aarch64'
  i386_ss.add(when: 'CONFIG_TCG', if_true: files('host-fpenv-aarch64.c'))
  i386_ss.add(when: 'CONFIG_TCG', if_true: files('direct/unit.c', 'direct/x87-fast.S'))
endif

subdir('system')
subdir('user')
