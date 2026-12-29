//! Names as bytes, and the namespace resolver that hands them out.

use ::quick_xml::name as x;

use super::events::Event;

macro_rules! name {
    ($name:ident) => {
        impl<'a> $name<'a> {
            pub const fn into_inner(self) -> &'a [u8] {
                self.0
            }
        }

        impl AsRef<[u8]> for $name<'_> {
            fn as_ref(&self) -> &[u8] {
                self.0
            }
        }
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct QName<'a>(pub &'a [u8]);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LocalName<'a>(pub(super) &'a [u8]);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Prefix<'a>(&'a [u8]);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Namespace<'a>(pub &'a [u8]);
name!(QName);
name!(LocalName);
name!(Prefix);
name!(Namespace);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrefixDeclaration<'a> {
    Default,
    Named(&'a [u8]),
}

impl<'a> QName<'a> {
    fn split(self) -> Option<(&'a [u8], &'a [u8])> {
        let colon = self.0.iter().position(|b| *b == b':')?;
        Some((&self.0[..colon], &self.0[colon + 1..]))
    }

    pub fn local_name(&self) -> LocalName<'a> {
        LocalName(self.split().map_or(self.0, |(_, local)| local))
    }

    pub fn prefix(&self) -> Option<Prefix<'a>> {
        self.split().map(|(prefix, _)| Prefix(prefix))
    }

    pub fn as_namespace_binding(&self) -> Option<PrefixDeclaration<'a>> {
        match self.0.strip_prefix(b"xmlns")? {
            [] => Some(PrefixDeclaration::Default),
            [b':', prefix @ ..] => Some(PrefixDeclaration::Named(prefix)),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolveResult<'ns> {
    Unbound,
    Bound(Namespace<'ns>),
    /// The prefix that nothing declares.
    Unknown(Vec<u8>),
}

fn resolved(result: x::ResolveResult<'_>) -> ResolveResult<'_> {
    match result {
        x::ResolveResult::Unbound => ResolveResult::Unbound,
        x::ResolveResult::Bound(x::Namespace(uri)) => {
            ResolveResult::Bound(Namespace(uri.as_bytes()))
        }
        x::ResolveResult::Unknown(prefix) => ResolveResult::Unknown(prefix.into()),
    }
}

pub struct NamespaceResolverMut<'r>(pub(super) &'r mut x::NamespaceResolver);

impl NamespaceResolverMut<'_> {
    /// A name or namespace that is not UTF-8 is not bound.
    // The copied code only asks whether it was.
    #[allow(clippy::result_unit_err)]
    pub fn add(
        &mut self,
        prefix: PrefixDeclaration<'_>,
        namespace: Namespace<'_>,
    ) -> Result<(), ()> {
        let prefix = match prefix {
            PrefixDeclaration::Default => x::PrefixDeclaration::Default,
            PrefixDeclaration::Named(name) => {
                x::PrefixDeclaration::Named(std::str::from_utf8(name).map_err(|_| ())?)
            }
        };
        let namespace = x::Namespace(std::str::from_utf8(namespace.0).map_err(|_| ())?);
        self.0.add(prefix, namespace).map_err(|_| ())
    }
}

/// What the names of the last event read resolve to.
#[derive(Clone, Copy)]
pub struct NamespaceResolver<'r>(pub(super) &'r x::NamespaceResolver);

impl<'r> NamespaceResolver<'r> {
    fn resolve<'n>(
        &self,
        name: QName<'n>,
        use_default: bool,
    ) -> (ResolveResult<'r>, LocalName<'n>) {
        // Only names made by the caller can be other than UTF-8: they have no binding.
        let result = match std::str::from_utf8(name.0) {
            Ok(text) => resolved(self.0.resolve_prefix(x::QName(text).prefix(), use_default)),
            Err(_) => ResolveResult::Unbound,
        };
        (result, name.local_name())
    }

    pub fn resolve_element<'n>(&self, name: QName<'n>) -> (ResolveResult<'r>, LocalName<'n>) {
        self.resolve(name, true)
    }

    pub fn resolve_attribute<'n>(&self, name: QName<'n>) -> (ResolveResult<'r>, LocalName<'n>) {
        self.resolve(name, false)
    }

    pub fn resolve_event<'i>(&self, event: Event<'i>) -> (ResolveResult<'r>, Event<'i>) {
        let namespace = match &event {
            Event::Start(e) | Event::Empty(e) => self.resolve_element(e.name()).0,
            Event::End(e) => self.resolve_element(e.name()).0,
            _ => ResolveResult::Unbound,
        };
        (namespace, event)
    }
}
