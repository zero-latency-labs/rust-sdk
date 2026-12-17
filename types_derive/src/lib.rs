//! Derive macro for the `Invariant` trait in `primitives`.

use proc_macro::TokenStream;
use quote::{format_ident, quote};
use syn::{Data, DeriveInput, Error, Fields, parse_macro_input};

/// Derives `Invariant` for a `repr(C)` struct with named fields, generating its wire twin.
///
/// For a struct `Foo`, this emits:
/// - `WireFoo`: a `repr(C)` twin with every field wrapped in `Wire<T>`, deriving zerocopy's
///   `TryFromBytes` so it can be decoded from untrusted bytes. Fields whose types carry no value
///   invariant (`IdentityInvariant`, `Raw = Self`) keep their structural zerocopy validation and
///   their `check()` compiles to nothing; fields with real invariants (e.g. `PriceOfAtom`) decode
///   unchecked and are range-checked in `from_raw`.
/// - `unsafe impl Invariant for Foo` with `Raw = WireFoo` and a field-exhaustive `from_raw`
///   converting every field through `Wire::check`.
/// - Compile-time layout asserts: struct size and alignment, per-field offsets, and per-field
///   size/alignment of `Wire<T>` against `T`.
///
/// # Safety of the generated `unsafe impl`
///
/// The `Invariant` contract requires layout identity between `Self` and `Self::Raw`, and that
/// `from_raw` is value-preserving. Both hold mechanically: the twin is `repr(C)` with the same
/// fields in the same order, each wrapped in `Wire<T>` (`repr(transparent)` over `T::Raw`,
/// which is layout-identical to `T` by `T`'s own `Invariant` contract), and the generated
/// `from_raw` copies every field verbatim through `check`. The emitted const asserts pin the
/// layout so a contract violation in a field type's `Invariant` impl fails to compile rather
/// than miscompiling the cast in `checked_ref`.
///
/// The expansion references `Invariant` and `Wire` unqualified; both must be in scope at the
/// derive site (they are defined in `primitives::invariant`).
#[proc_macro_derive(Invariant)]
pub fn derive_invariant(input: TokenStream) -> TokenStream {
    expand(parse_macro_input!(input as DeriveInput))
        .unwrap_or_else(Error::into_compile_error)
        .into()
}

fn expand(input: DeriveInput) -> syn::Result<proc_macro2::TokenStream> {
    let name = &input.ident;
    let vis = &input.vis;

    if !input.generics.params.is_empty() {
        return Err(Error::new_spanned(
            &input.generics,
            "#[derive(Invariant)] does not support generic structs",
        ));
    }

    let has_repr_c = input.attrs.iter().any(|attr| {
        attr.path().is_ident("repr")
            && attr
                .meta
                .require_list()
                .map(|list| {
                    list.tokens
                        .to_string()
                        .split(',')
                        .any(|token| token.trim() == "C")
                })
                .unwrap_or(false)
    });
    if !has_repr_c {
        return Err(Error::new_spanned(
            name,
            "#[derive(Invariant)] requires #[repr(C)]: layout identity with the generated wire \
             twin depends on it",
        ));
    }

    let Data::Struct(data) = &input.data else {
        return Err(Error::new_spanned(
            name,
            "#[derive(Invariant)] only supports structs",
        ));
    };
    let Fields::Named(fields) = &data.fields else {
        return Err(Error::new_spanned(
            name,
            "#[derive(Invariant)] only supports structs with named fields",
        ));
    };

    let twin = format_ident!("Wire{name}");
    let twin_doc =
        format!("Wire twin of [`{name}`]: identical layout, every field decoded through [`Wire`].");

    let field_vis: Vec<_> = fields.named.iter().map(|f| &f.vis).collect();
    let field_ident: Vec<_> = fields.named.iter().map(|f| &f.ident).collect();
    let field_ty: Vec<_> = fields.named.iter().map(|f| &f.ty).collect();

    Ok(quote! {
        #[doc = #twin_doc]
        #[repr(C)]
        #[derive(::zerocopy::TryFromBytes, ::zerocopy::KnownLayout, ::zerocopy::Immutable)]
        #[derive(::core::clone::Clone, ::core::marker::Copy, ::core::fmt::Debug)]
        #vis struct #twin {
            #( #field_vis #field_ident: Wire<#field_ty>, )*
        }

        unsafe impl Invariant for #name {
            type Raw = #twin;

            #[inline]
            fn from_raw(raw: #twin) -> ::core::option::Option<Self> {
                ::core::option::Option::Some(Self {
                    #( #field_ident: raw.#field_ident.check()?, )*
                })
            }
        }

        const _: () = {
            assert!(::core::mem::size_of::<#name>() == ::core::mem::size_of::<#twin>());
            assert!(::core::mem::align_of::<#name>() == ::core::mem::align_of::<#twin>());
            #(
                assert!(
                    ::core::mem::offset_of!(#name, #field_ident)
                        == ::core::mem::offset_of!(#twin, #field_ident)
                );
                assert!(
                    ::core::mem::size_of::<#field_ty>()
                        == ::core::mem::size_of::<Wire<#field_ty>>()
                );
                assert!(
                    ::core::mem::align_of::<#field_ty>()
                        == ::core::mem::align_of::<Wire<#field_ty>>()
                );
            )*
        };
    })
}
