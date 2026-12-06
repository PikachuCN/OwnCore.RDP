//! 极简双态桌面业务视图模块：
//! - `pairing_home`：状态 A（未配对/已锁定主页，正中悬浮液态玻璃二维码配对主卡）
//! - `hosts`：状态 B（RemoteDesktopManager 风格精简工具栏 + 单一高通透服务器列表 + 状态栏 + 主机/导入弹窗）
//! - `sessions`：Windows 原生 `mstscax.dll` 多会话控制台（40px 顶栏 + 多屏排列 + 群控条 + 液态玻璃会话卡片 + 密码弹窗）
//! - `modals`：二级菜单收纳的全部高清晰居中弹窗（TOTP/本地库/服务端代理/外观皮肤/分组/自定义列/备份/设置/日志/冲突）

pub mod hosts;
pub mod modals;
pub mod pairing_home;
pub mod sessions;
