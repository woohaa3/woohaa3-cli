//! 集成测试共享辅具模块。
//!
//! 集成测试通过 `mod support;` 引入本模块，再按需使用
//! [`mock_sdk_env`] 中的 mock LLM 网关、mock npm registry 与伪 SDK 引擎包。
//!
//! 本模块本身不是独立的集成测试入口，`tests/support/mod.rs` 只由真正引用它的
//! 测试目标编译。
#![allow(dead_code)]

pub mod mock_sdk_env;
