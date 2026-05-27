# vim:syntax=apparmor
# AppArmor policy for a demo application
# Demonstrates: file rules, network, capability, signal, dbus

#include <tunables/global>

profile demo_app /usr/bin/demo_app flags=(complain) {
  # Include common abstractions
  #include <abstractions/base>

  # Capabilities
  capability net_bind_service,
  capability dac_override,

  # File access rules
  /usr/bin/demo_app          mr,
  /etc/demo_app.conf         r,
  /etc/demo_app.d/           r,
  /etc/demo_app.d/**         r,
  /var/log/demo_app.log      w,
  /var/run/demo_app.pid      rw,
  /tmp/demo_app.*            rw,
  /home/*/demo_data/**       rw,

  # Library access
  /usr/lib/x86_64-linux-gnu/libdemo*.so*  mr,
  /usr/lib/x86_64-linux-gnu/libssl*.so*   mr,

  # Network
  network inet stream,
  network inet dgram,
  network inet6 stream,

  # Signals
  signal send set=(term, kill) peer=demo_worker,
  signal receive set=(usr1) peer=unconfined,

  # DBus
  dbus send
       bus=system
       path=/org/demo/Service
       interface=org.demo.Interface
       member=DoAction
       peer=(name=org.demo.Service),

  # Execute transitions
  /usr/bin/demo_worker  px -> demo_worker,
  /bin/cat              rix,
  /usr/bin/grep         rix,

  # Deny rules (explicit security boundary)
  deny /etc/shadow      r,
  deny /etc/passwd      w,
  deny /proc/*/mem      rw,
}

profile demo_worker /usr/bin/demo_worker {
  /usr/bin/demo_worker       mr,
  /var/lib/demo_app/**       rw,
  /tmp/demo_worker.*         rw,

  signal receive set=(term, kill) peer=demo_app,

  network inet stream,
}
