//! Binary encoding for the crate's tests: `wincode` with variable-length integers, little-endian
//! byte order and `BincodeLen` sequence lengths.

use wincode::config::{Configuration, DEFAULT_PREALLOCATION_SIZE_LIMIT};
use wincode::error::ReadResult;
use wincode::int_encoding::{LittleEndian, VarInt};
use wincode::len::BincodeLen;
use wincode::{SchemaRead, SchemaWrite};

type Config =
    Configuration<true, DEFAULT_PREALLOCATION_SIZE_LIMIT, BincodeLen, LittleEndian, VarInt>;

const CONFIG: Config = Configuration::default()
    .with_varint_encoding()
    .with_little_endian();

pub(crate) fn encode<T>(value: &T) -> Vec<u8>
where
    T: SchemaWrite<Config, Src = T> + ?Sized,
{
    wincode::config::serialize(value, CONFIG).expect("an in-memory value encodes")
}

pub(crate) fn decode<'de, T>(bytes: &'de [u8]) -> ReadResult<T>
where
    T: SchemaRead<'de, Config, Dst = T>,
{
    wincode::config::deserialize(bytes, CONFIG)
}
