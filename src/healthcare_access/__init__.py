"""Access control building blocks for Django applications that handle health data.

Modules (import them directly; nothing here touches the ORM at import time):

* ``policy``      role- and object-level authorization, deny by default
* ``drf``         Django REST framework permission and viewset mixin
* ``backends``    authentication backend with lockout and uniform failure timing
* ``lockout``     (identifier, IP) / account / IP counters
* ``sessions``    idle and absolute session timeouts
* ``audit``       append-only security audit trail
* ``encryption``  AES-256-GCM model field with key rotation
* ``consent``     consent history and data-subject access report
"""

__version__ = "1.0.0"
