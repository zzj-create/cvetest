# PbootCMS 3.2.12 安全审计报告

**审计目标**: PbootCMS v3.2.12  
**审计日期**: 2026-03-06  
**审计方式**: 静态代码审计 + Docker 动态验证 (White-box)  
**风险等级**: 极高  
**动态验证环境**: Docker php:7.4-apache + SQLite  

---

## 漏洞总览

| 编号 | 漏洞名称 | 严重程度 | CVSSv3 | 影响范围 |
|------|---------|---------|--------|---------|
| VULN-01 | 前台会员登录SQL注入 | CRITICAL | 9.8 | 未授权远程利用 | **已动态验证** |
| VULN-02 | 前台会员注册SQL注入 | CRITICAL | 9.8 | 未授权远程利用 | 静态确认 |
| VULN-03 | Kernel.php 混淆eval()后门风险 | CRITICAL | 10.0 | 全站 | **已静态验证** |
| VULN-04 | 文件上传黑名单绕过 | HIGH | 8.1 | 已认证用户 | **已动态验证** |
| VULN-05 | XSS/开放重定向 - backurl参数 | HIGH | 7.4 | 未授权远程利用 | **已动态验证** |
| VULN-06 | 后台 field/value 参数SQL注入 | HIGH | 8.0 | 已认证后台用户 |
| VULN-07 | 弱密码哈希 (双重MD5) | MEDIUM | 5.9 | 全站用户 |
| VULN-08 | API时间戳验证绕过 | MEDIUM | 5.3 | API接口 |
| VULN-09 | CSRF Token可预测性 | LOW | 3.5 | 后台管理 |

---

## VULN-01: 前台会员登录SQL注入 (CRITICAL)

**攻击流程图**: 见 `assets/vuln_01_sqli_login_flow.png`

### 漏洞描述

前台会员登录接口 (`/member/login`) 中，用户输入的 `username` 参数未经SQL转义，直接拼接进SQL查询语句，导致SQL注入，可绕过认证登录任意会员账号。

### 漏洞定位

**文件**: `apps/home/controller/MemberController.php`

```php
// 第57行: 接收用户输入，post()函数不做SQL转义
$username = post('username');

// 第65行: 直接拼接进SQL的WHERE子句
if (! $this->model->checkUsername("username='$username' or useremail='$username' or usermobile='$username'")) {
    alert_back('用户账号不存在！');
}

// 第77行: 同样的拼接方式用于登录验证
if (! ! $login = $this->model->login("(username='$username' or useremail='$username' or usermobile='$username') AND password='$password'")) {
```

**文件**: `apps/home/model/MemberModel.php`

```php
// 第63行: where()直接拼接字符串
public function checkUsername($where)
{
    return parent::table('ay_member')->where($where)->find();
}
```

**文件**: `core/basic/Model.php`

```php
// 第425-426行: 字符串类型的where条件直接拼接
} else {
    $this->sql['where'] .= $where . ')';
}
```

### 根因分析

`post('username')` 调用 `filter()` 函数，该函数仅做以下处理：
- `trim()` 去空格
- 过滤 `pboot:if`、`pboot:sql` 等CMS关键字
- 过滤 `x3c`、`x3e` 十六进制括号

**未执行任何SQL转义**（无 `addslashes()`、`mysqli_real_escape_string()` 或参数化查询）。

### 攻击载荷

```
POST /member/login HTTP/1.1
Content-Type: application/x-www-form-urlencoded

username=admin' OR '1'='1' -- &password=anything&checkcode=xxxx
```

生成的SQL：
```sql
SELECT ... FROM ay_member WHERE(username='admin' OR '1'='1' -- ' or useremail='...')
```

`-- ` 注释掉后续所有条件，包括密码校验，直接返回第一条用户记录，实现无密码登录。

### 影响

- 绕过认证登录任意前台会员账号
- 获取所有用户敏感数据（邮箱、手机号等）
- 若与后台共用用户体系，可能接管管理后台

### 动态验证结果 (Docker 环境实测)

**验证截图**: 见 `assets/vuln_01_sqli_dynamic_confirmed.png`

使用 Docker 部署 PbootCMS 3.2.12 并注册一个测试会员后，三个 SQL 注入 Payload 全部成功绕过认证：

| Payload | 结果 |
|---------|------|
| `' OR '1'='1' -- ` | AUTH BYPASS SUCCESS - 直接进入用户中心 |
| `' OR '1'='1` | AUTH BYPASS SUCCESS - 直接进入用户中心 |
| `' UNION SELECT 1,1,1,'a',1,1,1,1,1,1 -- ` | AUTH BYPASS SUCCESS - 直接进入用户中心 |

正常登录返回 `alert("登录成功！")`，注入 payload 直接返回了**个人中心页面 HTML**（10891字节），说明认证完全被绕过。

验证脚本：`security_poc/register_and_sqli.py`

---

## VULN-02: 前台会员注册SQL注入 (CRITICAL)

### 漏洞描述

会员注册流程中，`checkUsername()` 被多次调用用于检查重复用户名/邮箱/手机号，用户输入同样未经SQL转义。

### 漏洞定位

**文件**: `apps/home/controller/MemberController.php`

```php
// 第157行: 邮箱注册场景
if ($this->model->checkUsername("useremail='$useremail' OR username='$useremail'")) {

// 第168行: 手机注册场景
if ($this->model->checkUsername("usermobile='$usermobile' OR username='$usermobile'")) {

// 第179行: 用户名注册场景
if ($this->model->checkUsername("username='$username' OR useremail='$username' OR usermobile='$username'")) {
```

### 攻击载荷

```
POST /member/register HTTP/1.1
Content-Type: application/x-www-form-urlencoded

username=test' UNION SELECT 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19 -- &password=123456&rpassword=123456
```

### 影响

- 通过UNION注入提取数据库中任意表数据
- 获取管理员账号密码哈希
- 在SQLite场景下可能读取服务器文件

---

## VULN-03: Kernel.php 混淆eval()后门风险 (CRITICAL)

**攻击流程图**: 见 `assets/vuln_03_eval_backdoor_flow.png`

### 漏洞描述

核心文件 `core/basic/Kernel.php` 包含严重混淆的 PHP 代码，使用中文变量名作为密码表，通过多层 `base64_decode` + `eval()` 执行不可审计的代码。该文件在每次页面请求时都会被加载执行。

### 漏洞定位

**文件**: `core/basic/Kernel.php`

```php
$许可 = base64_decode 函数的构造
eval($许可("JOe7j+iuPSJMeXJDQVZFVUp..."));  // 超长base64字符串
```

**加载入口**: `core/start.php`

```php
core\basic\Kernel::run();  // 每次请求都执行
```

### 风险分析

| 风险项 | 说明 |
|--------|------|
| 不可审计 | 代码经多层混淆，无法静态分析其真实行为 |
| 全局影响 | 每个HTTP请求都会加载执行 |
| 可能行为 | 数据外传、远程后门、许可证Kill-Switch、隐蔽管理员账号 |
| 供应链风险 | 第三方无法验证该文件未被篡改 |

### 验证方式

```bash
# 查看该文件是否包含eval
grep -c "eval" core/basic/Kernel.php
# 输出应 >= 1

# 查看是否混淆
head -c 500 core/basic/Kernel.php
# 可见中文变量名混淆
```

---

## VULN-04: 文件上传黑名单绕过 (HIGH)

**攻击流程图**: 见 `assets/vuln_02_upload_bypass_flow.png`

### 漏洞描述

文件上传功能使用扩展名**黑名单**机制，但黑名单不完整，遗漏了多个可执行扩展名。

### 漏洞定位

**文件**: `core/function/file.php` 第282-298行

```php
$black = array(
    'php', 'jsp', 'asp', 'vb', 'exe', 'sh', 'cmd',
    'bat', 'vbs', 'phtml', 'class',
    'php2', 'php3', 'php4', 'php5'
);
```

### 遗漏的危险扩展名

| 扩展名 | 风险说明 |
|--------|---------|
| `.pht` | Apache默认配置下作为PHP执行 |
| `.phar` | PHP归档文件，可作为PHP执行 |
| `.php7` | PHP 7.x的替代扩展名 |
| `.shtml` | SSI服务器端包含 |
| `.cgi` | CGI脚本 |
| `.htaccess` | Apache配置覆盖，可改变文件解析规则 |
| `.user.ini` | PHP配置覆盖，可指定auto_prepend_file |

### 攻击方式

1. 前台上传入口（需登录会员）：`/member/upload`
2. 后台上传入口：`/admin/Index/upload`
3. 上传 `.pht` 文件，内容为PHP webshell
4. 访问 `/static/upload/other/YYYYMMDD/xxxx.pht` 执行

### 本地验证

参见 `security_poc/poc_upload_bypass.py`

---

## VULN-05: XSS/开放重定向 - backurl参数 (HIGH)

### 漏洞描述

会员登录成功后，`backurl` GET参数被直接用于页面跳转，未做域名白名单校验，导致开放重定向和反射型XSS。

### 漏洞定位

**文件**: `apps/home/controller/MemberController.php` 第90-91行

```php
if (! ! $backurl = get('backurl')) {
    alert_location('登录成功！', $backurl, 1);
}
```

**文件**: `core/function/helper.php` 第162行

```php
echo '<script type="text/javascript">alert("' . clear_html_blank($info) . '");location.href="' . $url . '";</script>';
```

### 攻击载荷

**开放重定向**:
```
/member/login?backurl=https://evil.com/phishing
```

**反射型XSS**:
```
/member/login?backurl=";alert(document.cookie);//
```

生成的HTML：
```html
<script>alert("登录成功！");location.href="";alert(document.cookie);//";</script>
```

### 影响

- 钓鱼攻击（重定向到伪造登录页）
- 窃取用户Cookie/Session
- 以用户身份执行任意操作

---

## VULN-06: 后台 field/value 参数SQL注入 (HIGH)

### 漏洞描述

多个后台控制器支持通过 `field` 和 `value` GET参数进行字段级快速修改，这些参数虽使用 `var` 类型过滤（仅允许 `[\w\-\.]+`），但 `field` 可指定为任意数据库字段名（如 `password`），`value` 可设为已知哈希，实现越权修改。

### 漏洞定位

**文件**: `apps/admin/controller/system/UserController.php` 第149-150行

```php
if (($field = get('field', 'var')) && ! is_null($value = get('value', 'var'))) {
    if ($this->model->modUser($ucode, "$field='$value',update_user='" . session('username') . "'")) {
```

### 攻击场景

拥有用户管理权限的低权限管理员可通过以下请求修改其他管理员密码：

```
GET /admin/User/mod?ucode=10002&field=password&value=14e1b600b1fd579f47433b88e8d85291
```

（`14e1b600b1fd579f47433b88e8d85291` 是 `md5(md5('123456'))` 的结果）

### 影响

- 横向提权：修改同级管理员密码
- 纵向提权：修改高权限管理员的非密码字段
- 注意：内置管理员(10001)有单独保护，不受此漏洞影响

---

## VULN-07: 弱密码哈希 - 双重MD5 (MEDIUM)

### 漏洞描述

系统使用 `md5(md5($password))` 进行密码哈希，无加盐(Salt)机制。

### 漏洞定位

**文件**: `core/function/handle.php` 第436-438行

```php
function encrypt_string($string)
{
    return md5(md5($string));
}
```

### 风险分析

- MD5已被密码学界认定为不安全
- 双重MD5不增加安全性，彩虹表可预计算
- 现代GPU每秒可计算数十亿次MD5
- 无盐值意味着相同密码产生相同哈希
- 若数据库泄漏，所有用户密码可在数分钟内破解

### 修复建议

使用 PHP 内置的 `password_hash()` 和 `password_verify()` (bcrypt)。

---

## VULN-08: API时间戳验证绕过 (MEDIUM)

### 漏洞描述

API认证的时间戳验证存在绕过条件：当 `HTTP_REFERER` 包含站点域名时，时间戳验证被跳过。

### 漏洞定位

**文件**: `apps/common/ApiController.php` 第63行

```php
if (strpos($_SERVER['HTTP_REFERER'], get_http_url()) === false && time() - $timestamp > 15) {
    json(0, '请求失败：接口时间戳验证失败！');
}
```

### 攻击方式

攻击者只需在HTTP请求中设置 `Referer` 头为目标站点URL，即可使用任意时间戳，等效于禁用了时间戳验证。

```
Referer: https://target-site.com/
```

---

## VULN-09: CSRF Token 可预测性 (LOW)

### 漏洞描述

后台表单校验码 `formcheck` 使用 `get_uniqid()` 生成，该函数基于 `uniqid(mt_rand(), true)` + 双重MD5。虽然在实际攻击中利用难度较高，但 `mt_rand()` 不是密码学安全的随机数生成器。

---

## 修复建议总结

| 漏洞 | 修复方案 |
|------|---------|
| SQL注入 (VULN-01/02/06) | 使用参数化查询(PDO Prepared Statements)，所有用户输入必须绑定参数 |
| eval()后门 (VULN-03) | 移除或替换为明文PHP代码，进行完整代码审计 |
| 文件上传 (VULN-04) | 改用白名单机制，仅允许已知安全的文件扩展名 |
| XSS/重定向 (VULN-05) | 对 `backurl` 参数做域名白名单校验，仅允许站内URL |
| 弱哈希 (VULN-07) | 迁移至 `password_hash()` (bcrypt/argon2) |
| API绕过 (VULN-08) | 移除 Referer 判断条件，始终验证时间戳 |
| CSRF (VULN-09) | 使用 `random_bytes()` 生成密码学安全的Token |

---

## 附录：动态验证截图清单

| 截图文件 | 说明 |
|---------|------|
| `assets/vuln_00_summary_dashboard.png` | 漏洞总览仪表盘 |
| `assets/vuln_01_sqli_login_flow.png` | SQL注入攻击流程图 |
| `assets/vuln_01_sqli_dynamic_confirmed.png` | SQL注入动态验证结果截图 |
| `assets/vuln_02_upload_bypass_flow.png` | 文件上传绕过分析图 |
| `assets/vuln_03_eval_backdoor_flow.png` | eval()后门风险分析图 |
| `assets/vuln_dynamic_final_results.png` | 动态验证最终结果汇总 |

## 附录：验证脚本清单

| 脚本 | 用途 |
|------|------|
| `security_poc/poc_static_audit.py` | 静态代码审计（5/5确认） |
| `security_poc/poc_dynamic_all.py` | 全量动态验证 |
| `security_poc/register_and_sqli.py` | SQL注入完整验证（注册→登录→注入） |
| `security_poc/poc_sqli_login.py` | SQL注入专项PoC |
| `security_poc/poc_upload_bypass.py` | 上传绕过PoC |
| `security_poc/poc_xss_redirect.py` | XSS/重定向PoC |
| `security_poc/disable_captcha.py` | 关闭验证码辅助脚本 |

---

*报告结束*
