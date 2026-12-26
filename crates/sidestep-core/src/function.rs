//! Function-pointer types that a [`crate::Detour`] can hold.

/// A function-pointer type, such as `unsafe extern "system" fn(u32) -> i32`.
///
/// Implemented for function pointers of the `Rust`, `C` and `system` ABIs, safe or `unsafe`, with up to 12 parameters.
///
/// # Safety
///
/// Implementors must be pointer-sized and convert to and from a code address without changing it.
pub unsafe trait Function: Copy + Send + Sync + 'static {
    /// The code address the pointer holds.
    fn to_address(self) -> u64;

    /// The function pointer for a code address.
    ///
    /// # Safety
    ///
    /// `address` must be non-zero and point at code that follows this type's signature and ABI.
    unsafe fn from_address(address: u64) -> Self;
}

macro_rules! impl_function {
    ($($parameter:ident),*) => {
        impl_function!(@abi "Rust"; $($parameter),*);
        impl_function!(@abi "C"; $($parameter),*);
        impl_function!(@abi "system"; $($parameter),*);
    };
    (@abi $abi:literal; $($parameter:ident),*) => {
        // SAFETY: function pointers are pointer-sized and hold their code address unchanged.
        unsafe impl<Return: 'static, $($parameter: 'static),*> Function for extern $abi fn($($parameter),*) -> Return {
            fn to_address(self) -> u64 {
                self as usize as u64
            }
            unsafe fn from_address(address: u64) -> Self {
                // SAFETY: the caller guarantees `address` is non-zero code with this signature.
                unsafe { core::mem::transmute::<usize, Self>(address as usize) }
            }
        }
        // SAFETY: as above.
        unsafe impl<Return: 'static, $($parameter: 'static),*> Function for unsafe extern $abi fn($($parameter),*) -> Return {
            fn to_address(self) -> u64 {
                self as usize as u64
            }
            unsafe fn from_address(address: u64) -> Self {
                // SAFETY: as above.
                unsafe { core::mem::transmute::<usize, Self>(address as usize) }
            }
        }
    };
}

impl_function!();
impl_function!(A);
impl_function!(A, B);
impl_function!(A, B, C);
impl_function!(A, B, C, D);
impl_function!(A, B, C, D, E);
impl_function!(A, B, C, D, E, F);
impl_function!(A, B, C, D, E, F, G);
impl_function!(A, B, C, D, E, F, G, H);
impl_function!(A, B, C, D, E, F, G, H, I);
impl_function!(A, B, C, D, E, F, G, H, I, J);
impl_function!(A, B, C, D, E, F, G, H, I, J, K);
impl_function!(A, B, C, D, E, F, G, H, I, J, K, L);
