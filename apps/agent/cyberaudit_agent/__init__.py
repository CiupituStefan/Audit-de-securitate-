"""CYBERAUDIT PRO executor (Sprint 04).

One runtime, two modes:

* ``cloud``: a CYBERAUDIT PRO scanner worker. Only globally routable targets.
* ``local``: an agent installed inside the client's network. Only the address ranges
  authorised in each signed task; never loopback, link-local or metadata addresses.

The executor only makes outbound HTTPS requests (mutual TLS). It exposes no port,
has no remote shell and never executes commands received from the platform: it runs
the operations of its own built-in, versioned profile registry, with arguments built
internally from the verified task.
"""

__version__ = "0.4.0"
