# SPDX-License-Identifier: LGPL-2.1-or-later OR BSD-3-Clause

project('ld-so-daemon',
  'c',
  version: '0.0.0-alpha',
  meson_version: '>=0.52.1',
  license: ['LGPL-2.1-or-later', 'BSD-3-Clause'],
)

cc = meson.get_compiler('c')
conf = configuration_data()
prefixdir = get_option('prefix')
libdir = prefixdir / 'lib'
sysconfdir = prefixdir / get_option('sysconfdir')
client_exe = 'ld-so-client'
client_path = prefixdir / 'lib' / client_exe
conf.set_quoted('LIBDIR', libdir)
conf.set_quoted('SYSCONFDIR', sysconfdir)
conf.set_quoted('CLIENT', client_path)
config_h = configure_file(
  output: 'config.h',
  configuration: conf)

libsystemd = dependency('libsystemd')
libselinux = dependency('libselinux')
server = executable('ld-so-server',
  'ld-so-server.c',
  dependencies: [libsystemd, libselinux],
  install: true,
)

if get_option('b_coverage') != true and get_option('b_sanitize') == 'none'
  client = executable(client_exe,
    'ld-so-client.c',
    c_args: ['-nostdlib', '-nostartfiles', '-shared',
             '-fno-stack-protector', '-fvisibility=hidden'],
    link_args: ['-nostdlib', '-nostartfiles', '-shared'],
    install: true,
    pie: true,
  )

  test_1_lib = shared_library('test_1_lib',
    'src/test/hello_world_lib.c',
    c_args: ['-nostdlib', '-nostartfiles', '-shared', '-fPIC',
             '-fno-stack-protector'],
    link_args: ['-nostdlib', '-nostartfiles', '-shared', '-fPIC',
                '-Wl,--version-script=' + meson.source_root() / 'src/test/hello_world_lib.map'],
  )

  test_1 = executable('test_1',
    'src/test/hello_world.c',
    link_with: test_1_lib,
    c_args: ['-nostdlib', '-nostartfiles', '-shared', '-fPIC',
             '-fno-stack-protector'],
    link_args: ['-nostdlib', '-nostartfiles', '-shared', '-fPIC'],
    pie: true,
  )

  reloc_lib = shared_library('reloc_lib',
    'src/test/reloc_lib.c',
    c_args: ['-nostdlib', '-nostartfiles', '-shared', '-fPIC',
             '-fno-stack-protector', '-fno-asynchronous-unwind-tables',
             '-fno-unwind-tables'],
    link_args: ['-nostdlib', '-nostartfiles', '-shared', '-fPIC',
                '-Wl,-init,lib_legacy_init'],
    override_options: ['b_lundef=false'],
  )

  reloc_test = executable('reloc_test',
    'src/test/reloc_main.c',
    link_with: reloc_lib,
    c_args: ['-nostdlib', '-nostartfiles', '-fno-PIC',
             '-fno-stack-protector', '-fno-asynchronous-unwind-tables',
             '-fno-unwind-tables'],
    link_args: ['-nostdlib', '-nostartfiles', '-no-pie',
                '-Wl,-init,main_legacy_init'],
    pie: false,
    build_rpath: '$ORIGIN/',
  )

  gen = meson.source_root() / 'src/test/generator.py'
  test_profile = 'TEST'
  mytarget = custom_target('targetname',
    output: test_profile,
    input: test_1,
    build_by_default: true,
    capture: true,
    command: [gen, '@0@/test_1'.format(meson.build_root())]
    )

  reloc_profile = 'RELOC_TEST'
  reloc_target = custom_target('reloc-profile',
    output: reloc_profile,
    input: reloc_test,
    build_by_default: true,
    capture: true,
    command: [gen, '@0@/reloc_test'.format(meson.build_root())]
    )

  stock_hello = executable('stock_hello',
    'src/test/stock_hello.c',
    link_args: ['-Wl,-z,relro,-z,now'],
    pie: true,
  )

  libc_path = run_command(
    cc.cmd_array() + ['-print-file-name=libc.so.6'],
    check: true).stdout().strip()
  ld_linux_path = run_command(
    cc.cmd_array() + ['-print-file-name=ld-linux-x86-64.so.2'],
    check: true).stdout().strip()
  if not libc_path.startswith('/') or not ld_linux_path.startswith('/')
    error('Could not locate the C runtime and dynamic loader')
  endif

  stock_profile_conf = configuration_data()
  stock_profile_conf.set('LIBC_PATH', libc_path)
  stock_profile_conf.set('LD_LINUX_PATH', ld_linux_path)
  stock_profile_conf.set('STOCK_HELLO_PATH', stock_hello.full_path())
  configure_file(
    input: 'src/test/stock_hello.profile.in',
    output: 'STOCK_TEST',
    configuration: stock_profile_conf,
  )

  ifunc_lib = shared_library('ifunc_lib',
    'src/test/ifunc_lib.c',
    c_args: ['-nostdlib', '-nostartfiles', '-shared', '-fPIC',
             '-fno-stack-protector'],
    link_args: ['-nostdlib', '-nostartfiles', '-shared', '-fPIC',
                '-Wl,-z,relro,-z,now'],
  )

  ifunc_test = executable('ifunc_test',
    'src/test/ifunc_main.c',
    link_with: ifunc_lib,
    c_args: ['-nostdlib', '-nostartfiles', '-fPIC',
             '-fno-stack-protector'],
    link_args: ['-nostdlib', '-nostartfiles', '-fPIC',
                '-Wl,-z,relro,-z,now'],
    pie: true,
    build_rpath: '$ORIGIN/',
  )

  ifunc_profile = 'IFUNC_TEST'
  ifunc_target = custom_target('ifunc-profile',
    output: ifunc_profile,
    input: ifunc_test,
    build_by_default: true,
    capture: true,
    command: [gen, '@0@/ifunc_test'.format(meson.build_root())]
    )
endif

test_2 = executable('test_2',
  'ld-so-server.c',
  dependencies: [libsystemd, libselinux],
  c_args: [
    '-DPROFILE_DIR="."',
    '-DFORCE_UNIT="@0@/TEST"'.format(meson.build_root()),
    '-DFORCE_CLIENT="@0@"'.format(meson.build_root() / client_exe)
  ]
)

test_3 = executable('test_3',
  'ld-so-server.c',
  dependencies: [libsystemd, libselinux],
  c_args: [
    '-DPROFILE_DIR="."',
    '-DFORCE_UNIT="@0@/RELOC_TEST"'.format(meson.build_root()),
    '-DFORCE_CLIENT="@0@"'.format(meson.build_root() / client_exe)
  ]
)

test_4 = executable('test_4',
  'ld-so-server.c',
  dependencies: [libsystemd, libselinux],
  c_args: [
    '-DPROFILE_DIR="."',
    '-DFORCE_UNIT="@0@/IFUNC_TEST"'.format(meson.build_root()),
    '-DFORCE_CLIENT="@0@"'.format(meson.build_root() / client_exe)
  ]
)


if get_option('b_coverage') != true and get_option('b_sanitize') == 'none'
  test('demo', find_program('python3'),
    args: [meson.source_root() / 'src/test/test_demo.py',
           test_2.full_path(),
           meson.build_root() / client_exe],
    depends: [mytarget],
    is_parallel: false,
  )

  test('relocations-tls-init', find_program('python3'),
    args: [meson.source_root() / 'src/test/test_demo.py',
           test_3.full_path(),
           meson.build_root() / client_exe,
           'reloc'],
    depends: [reloc_target],
    is_parallel: false,
  )

  test('ifunc-deferred', find_program('python3'),
    args: [meson.source_root() / 'src/test/test_ifunc_deferred.py',
           test_4.full_path(),
           meson.build_root() / client_exe],
    depends: [ifunc_target],
    is_parallel: false,
  )
endif
