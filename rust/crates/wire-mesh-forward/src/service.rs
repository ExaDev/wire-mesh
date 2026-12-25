//! What a forward goes to, and how a capability scope names it.

use wire_mesh_kernel::wire::tokens::CapabilityScope;

/// The scope kind of a service.
pub const SERVICE_SCOPE_KIND: &str = "service";

const TCP: &str = "tcp";
const NAMED: &str = "named";

/// The longest host or name, in bytes: the longest a DNS name can be written.
const MAX_NAME_LENGTH: usize = 253;

/// A service a peer may offer.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Service {
    /// A TCP port, as the peer that offers it reaches it: `localhost` is that peer's own machine.
    Tcp {
        /// A DNS name or an IP address, an IPv6 one without brackets.
        host: String,
        /// The port.
        port: u16,
    },
    /// A service the offering application knows by name.
    Named(String),
}

/// Why a scope or a service is not one a forward can go to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceError {
    /// The scope is of another kind.
    WrongKind,
    /// The scope covers more than one service, or its path is not that of one.
    NotOneService,
}

impl std::fmt::Display for ServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ServiceError::WrongKind => "the scope is not a service's",
            ServiceError::NotOneService => "the scope does not name one service",
        })
    }
}

impl std::error::Error for ServiceError {}

/// Whether `name` can be one segment of a scope's path and nothing else.
fn is_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LENGTH
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'/')
}

impl Service {
    /// The scope that names this service and no other: `tcp/<host>/<port>` or `named/<name>`. Each part is a whole segment, so a token for port 80 does not cover port 8080.
    ///
    /// # Errors
    ///
    /// [`ServiceError::NotOneService`] for a host or a name that is empty, over 253 bytes, `.`, `..`, or holds a slash, a space or anything but printable ASCII.
    pub fn scope(&self) -> Result<CapabilityScope, ServiceError> {
        let path = match self {
            Service::Tcp { host, port } if is_name(host) => format!("{TCP}/{host}/{port}"),
            Service::Named(name) if is_name(name) => format!("{NAMED}/{name}"),
            _ => return Err(ServiceError::NotOneService),
        };
        Ok(CapabilityScope {
            kind: SERVICE_SCOPE_KIND.to_owned(),
            path: Some(path),
        })
    }

    /// The service `scope` names.
    ///
    /// # Errors
    ///
    /// [`ServiceError`]. A path has one spelling, so a port with a sign or a leading zero is refused.
    pub fn from_scope(scope: &CapabilityScope) -> Result<Self, ServiceError> {
        if scope.kind != SERVICE_SCOPE_KIND {
            return Err(ServiceError::WrongKind);
        }
        let path = scope.path.as_deref().ok_or(ServiceError::NotOneService)?;
        let mut parts = path.split('/');
        let service = match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(TCP), Some(host), Some(port), None) => Service::Tcp {
                host: host.to_owned(),
                port: port.parse().map_err(|_| ServiceError::NotOneService)?,
            },
            (Some(NAMED), Some(name), None, None) => Service::Named(name.to_owned()),
            _ => return Err(ServiceError::NotOneService),
        };
        if service.scope()? != *scope {
            return Err(ServiceError::NotOneService);
        }
        Ok(service)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(path: Option<&str>) -> CapabilityScope {
        CapabilityScope {
            kind: SERVICE_SCOPE_KIND.to_owned(),
            path: path.map(str::to_owned),
        }
    }

    fn tcp(host: &str, port: u16) -> Service {
        Service::Tcp {
            host: host.to_owned(),
            port,
        }
    }

    #[test]
    fn a_service_reads_back_from_its_scope() {
        for service in [
            tcp("localhost", 22),
            tcp("::1", 443),
            Service::Named("models".to_owned()),
        ] {
            assert_eq!(
                Service::from_scope(&service.scope().expect("scope")),
                Ok(service)
            );
        }
    }

    #[test]
    fn a_scope_that_names_no_single_service_is_refused() {
        for path in [
            None,
            Some(""),
            Some("tcp"),
            Some("tcp/localhost"),
            Some("tcp/localhost/"),
            Some("tcp/localhost/080"),
            Some("tcp/localhost/+80"),
            Some("tcp/localhost/65536"),
            Some("tcp/localhost/80/x"),
            Some("tcp//80"),
            Some("tcp/../80"),
            Some("/tcp/localhost/80"),
            Some("named/"),
            Some("named/a/b"),
            Some("named/a b"),
            Some("udp/localhost/53"),
        ] {
            assert_eq!(
                Service::from_scope(&scope(path)),
                Err(ServiceError::NotOneService),
                "{path:?}"
            );
        }
        let folder = CapabilityScope {
            kind: "folder".to_owned(),
            path: Some("tcp/localhost/80".to_owned()),
        };
        assert_eq!(Service::from_scope(&folder), Err(ServiceError::WrongKind));
    }

    #[test]
    fn one_port_does_not_cover_a_port_that_starts_with_its_digits() {
        let covers = |held: &CapabilityScope, port| {
            tcp("localhost", port)
                .scope()
                .expect("scope")
                .is_within(held)
        };
        let port_80 = tcp("localhost", 80).scope().expect("scope");
        assert!(covers(&port_80, 80));
        assert!(!covers(&port_80, 8080));
        assert!(covers(&scope(Some("tcp/localhost")), 8080));
        assert!(!covers(&scope(Some("tcp/local")), 8080));
    }
}
