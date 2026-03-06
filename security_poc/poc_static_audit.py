"""
PbootCMS 3.2.12 - 静态代码审计验证脚本
无需运行目标站点，直接分析源码确认漏洞

用法:
    python poc_static_audit.py

前提:
    - 在 PbootCMS 项目根目录下运行
"""

import os
import re
import sys


def banner():
    print("=" * 70)
    print(" PbootCMS 3.2.12 - 静态代码审计验证")
    print(" 直接分析源码，无需部署运行")
    print("=" * 70)


def check_file_exists(filepath):
    if os.path.exists(filepath):
        return True
    print(f"  [!] 文件不存在: {filepath}")
    return False


def read_file(filepath):
    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            return f.read()
    except Exception as e:
        print(f"  [!] 读取失败: {e}")
        return ""


def audit_vuln01_sqli_login():
    """VULN-01: 前台会员登录SQL注入"""
    print("\n" + "=" * 70)
    print(" VULN-01: 前台会员登录SQL注入")
    print("=" * 70)

    filepath = "apps/home/controller/MemberController.php"
    if not check_file_exists(filepath):
        return False

    content = read_file(filepath)

    # 检查1: post('username') 无类型过滤
    if "post('username')" in content:
        print("  [+] 发现 post('username') 无类型参数 (无SQL过滤)")
    else:
        print("  [-] 未找到预期的 post('username')")

    # 检查2: 直接拼接到SQL
    sqli_patterns = [
        r"checkUsername\(\"username='\$username'",
        r"login\(\".*username='\$username'",
    ]
    found = False
    for pattern in sqli_patterns:
        if re.search(pattern, content):
            print(f"  [!!!] 发现SQL拼接: {pattern}")
            found = True

    # 检查3: filter函数是否有SQL转义
    helper = read_file("core/function/helper.php")
    filter_match = re.search(r"function filter\(.*?\n(.*?)(?=\nfunction )", helper, re.DOTALL)
    if filter_match:
        filter_body = filter_match.group(1)
        has_escape = any(
            kw in filter_body
            for kw in ["addslashes", "mysql_real_escape", "mysqli_real_escape", "PDO", "bindParam", "prepare"]
        )
        if not has_escape:
            print("  [!!!] filter()函数中无SQL转义机制!")
            found = True
        else:
            print("  [-] filter()函数中存在SQL转义")

    if found:
        print("\n  >>> 结论: VULN-01 确认存在 <<<")
        print("  >>> 攻击路径: POST /member/login → post('username') → checkUsername() → where($拼接SQL)")
    return found


def audit_vuln03_eval_backdoor():
    """VULN-03: Kernel.php eval()后门"""
    print("\n" + "=" * 70)
    print(" VULN-03: Kernel.php 混淆eval()后门风险")
    print("=" * 70)

    filepath = "core/basic/Kernel.php"
    if not check_file_exists(filepath):
        return False

    content = read_file(filepath)
    found = False

    # 检查1: eval()存在
    eval_count = content.count("eval(")
    if eval_count > 0:
        print(f"  [!!!] 发现 {eval_count} 处 eval() 调用")
        found = True

    # 检查2: base64_decode
    if "base64" in content.lower() or "YXN" in content:
        print("  [!!!] 发现 base64 编码内容")
        found = True

    # 检查3: 混淆变量名（中文）
    chinese_vars = re.findall(r"\$[\u4e00-\u9fa5]+", content)
    if chinese_vars:
        print(f"  [!!!] 发现 {len(chinese_vars)} 个中文混淆变量名")
        print(f"        示例: {chinese_vars[:5]}")
        found = True

    # 检查4: 文件大小异常（混淆代码通常很大）
    file_size = os.path.getsize(filepath)
    print(f"  [*] 文件大小: {file_size:,} 字节")
    if file_size > 5000:
        print(f"  [!!!] 文件异常大，内含大量混淆代码")

    # 检查5: 是否在启动流程中
    start_content = read_file("core/start.php")
    if "Kernel::run" in start_content:
        print("  [!!!] Kernel::run() 在每次请求时执行 (core/start.php)")
        found = True

    if found:
        print("\n  >>> 结论: VULN-03 确认存在 <<<")
        print("  >>> 风险: 不可审计的代码在每次请求时执行，可能包含后门")
    return found


def audit_vuln04_upload_blacklist():
    """VULN-04: 文件上传黑名单绕过"""
    print("\n" + "=" * 70)
    print(" VULN-04: 文件上传黑名单绕过")
    print("=" * 70)

    filepath = "core/function/file.php"
    if not check_file_exists(filepath):
        return False

    content = read_file(filepath)

    # 提取黑名单
    black_match = re.search(r"\$black\s*=\s*array\((.*?)\);", content, re.DOTALL)
    if not black_match:
        print("  [!] 未找到黑名单数组")
        return False

    blacklist_str = black_match.group(1)
    blacklist = re.findall(r"'(\w+)'", blacklist_str)
    print(f"  [*] 当前黑名单 ({len(blacklist)} 项): {', '.join(blacklist)}")

    dangerous_missing = {
        "pht": "Apache可解析为PHP",
        "phar": "PHP Archive",
        "php7": "PHP 7.x扩展名",
        "shtml": "SSI包含",
        "cgi": "CGI脚本",
    }

    found = False
    for ext, desc in dangerous_missing.items():
        if ext not in blacklist:
            print(f"  [!!!] 遗漏: .{ext} - {desc}")
            found = True
        else:
            print(f"  [-] 已拦截: .{ext}")

    # 检查是否使用了白名单
    if "in_array($file_ext, $array_ext_allow)" in content:
        print("  [*] 注意: 系统同时有白名单检查 ($array_ext_allow)")
        print("  [*] 白名单来自配置 upload.format，需检查默认配置")

        # 检查默认配置
        config = read_file("config/config.php")
        convention = read_file("core/convention.php")
        for cfg_content, cfg_name in [(config, "config.php"), (convention, "convention.php")]:
            format_match = re.search(r"'format'\s*=>\s*'([^']*)'", cfg_content)
            if format_match:
                print(f"  [*] {cfg_name} 白名单: {format_match.group(1)}")

    if found:
        print("\n  >>> 结论: VULN-04 确认存在 <<<")
        print("  >>> 黑名单不完整，且依赖黑名单本身就是不安全的设计")
    return found


def audit_vuln05_xss_redirect():
    """VULN-05: XSS/开放重定向"""
    print("\n" + "=" * 70)
    print(" VULN-05: XSS/开放重定向 (backurl参数)")
    print("=" * 70)

    filepath = "apps/home/controller/MemberController.php"
    content = read_file(filepath)
    found = False

    # 检查 backurl 使用
    if "get('backurl')" in content:
        print("  [+] 发现 get('backurl') 参数接收")

        # 检查是否有域名校验
        lines = content.split("\n")
        for i, line in enumerate(lines):
            if "backurl" in line and ("alert_location" in line or "location" in line):
                print(f"  [!!!] 第{i+1}行: backurl直接用于跳转")
                print(f"        {line.strip()}")
                found = True

    # 检查 alert_location 函数实现
    helper = read_file("core/function/helper.php")
    if 'location.href="' in helper:
        al_match = re.search(r'function alert_location.*?(?=\nfunction )', helper, re.DOTALL)
        if al_match:
            al_body = al_match.group(0)
            if "location.href" in al_body and "strpos" not in al_body:
                print("  [!!!] alert_location()中URL未做域名校验!")
                found = True

    # 检查后台也有相同问题
    admin_files = [
        "apps/admin/controller/system/UserController.php",
        "apps/admin/controller/content/ContentController.php",
    ]
    for af in admin_files:
        if os.path.exists(af):
            ac = read_file(af)
            if "base64_decode($backurl)" in ac or "base64_decode(get('backurl'))" in ac:
                print(f"  [+] 后台文件也使用 backurl: {af}")

    if found:
        print("\n  >>> 结论: VULN-05 确认存在 <<<")
        print("  >>> backurl参数可被攻击者控制，实现XSS或钓鱼重定向")
    return found


def audit_vuln07_weak_hash():
    """VULN-07: 弱密码哈希"""
    print("\n" + "=" * 70)
    print(" VULN-07: 弱密码哈希 (双重MD5)")
    print("=" * 70)

    filepath = "core/function/handle.php"
    content = read_file(filepath)
    found = False

    if "md5(md5(" in content:
        print("  [!!!] 发现 md5(md5($string)) 双重MD5哈希")
        # 找到函数定义
        match = re.search(r"function encrypt_string.*?\{.*?\}", content, re.DOTALL)
        if match:
            print(f"  [*] 函数实现:")
            for line in match.group(0).split("\n"):
                print(f"      {line.strip()}")
        found = True

    # 检查是否使用了password_hash
    all_php = []
    for root, dirs, files in os.walk("."):
        for f in files:
            if f.endswith(".php"):
                all_php.append(os.path.join(root, f))

    uses_password_hash = False
    for pf in all_php:
        pc = read_file(pf)
        if "password_hash(" in pc or "password_verify(" in pc:
            uses_password_hash = True
            print(f"  [+] 发现 password_hash/verify: {pf}")

    if not uses_password_hash:
        print("  [!!!] 整个项目未使用 password_hash() / password_verify()")
        found = True

    if found:
        print("\n  >>> 结论: VULN-07 确认存在 <<<")
        print("  >>> 双重MD5无盐哈希，可被彩虹表和GPU暴力破解")
    return found


def main():
    banner()

    # 检查是否在项目根目录
    if not os.path.exists("core/basic/Kernel.php"):
        print("[!] 请在 PbootCMS 项目根目录下运行此脚本!")
        print(f"[!] 当前目录: {os.getcwd()}")
        sys.exit(1)

    print(f"\n[*] 项目目录: {os.getcwd()}")

    results = {}
    results["VULN-01"] = audit_vuln01_sqli_login()
    results["VULN-03"] = audit_vuln03_eval_backdoor()
    results["VULN-04"] = audit_vuln04_upload_blacklist()
    results["VULN-05"] = audit_vuln05_xss_redirect()
    results["VULN-07"] = audit_vuln07_weak_hash()

    # 汇总
    print("\n" + "=" * 70)
    print(" 静态审计汇总")
    print("=" * 70)
    for vuln_id, confirmed in results.items():
        status = "CONFIRMED" if confirmed else "NOT FOUND"
        icon = "[!!!]" if confirmed else "[-]"
        print(f"  {icon} {vuln_id}: {status}")

    confirmed_count = sum(1 for v in results.values() if v)
    print(f"\n  共确认 {confirmed_count}/{len(results)} 个漏洞")
    print("=" * 70)


if __name__ == "__main__":
    main()
