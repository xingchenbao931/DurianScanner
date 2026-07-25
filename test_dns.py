# -*- coding: utf-8 -*-
"""DNS 模块测试脚本 - 验证 dnspython 各记录类型解析能力"""
import dns.resolver
import json
import sys
import time

def test_dns(domain="example.com"):
    """对指定域名跑一次完整的 DNS 记录查询，模拟灴螃蟹.py 的 get_dns_records 逻辑"""
    print(f"=== DNS 测试: {domain} ===")
    print(f"dnspython 版本: {dns.version.version}")
    print(f"默认解析器: {dns.resolver.get_default_resolver().nameservers}")
    print()

    record_types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA']
    results = {}
    success_count = 0
    fail_count = 0

    for rtype in record_types:
        t0 = time.time()
        try:
            answers = dns.resolver.resolve(domain, rtype)
            records = [str(r) for r in answers]
            results[rtype] = records
            elapsed = (time.time() - t0) * 1000
            print(f"[OK]  {rtype:6s} ({elapsed:5.0f}ms): {', '.join(records) if records else '(空)'}")
            success_count += 1
        except dns.resolver.NoAnswer:
            results[rtype] = []
            print(f"[--]  {rtype:6s}: 无此类型记录 (NoAnswer)")
            fail_count += 1
        except dns.resolver.NXDOMAIN:
            results[rtype] = []
            print(f"[ERR] {rtype:6s}: 域名不存在 (NXDOMAIN)")
            fail_count += 1
        except dns.resolver.NoNameservers:
            results[rtype] = []
            print(f"[ERR] {rtype:6s}: 无可用NS服务器")
            fail_count += 1
        except dns.resolver.Timeout:
            results[rtype] = []
            print(f"[ERR] {rtype:6s}: 查询超时")
            fail_count += 1
        except Exception as e:
            results[rtype] = []
            print(f"[ERR] {rtype:6s}: {type(e).__name__}: {e}")
            fail_count += 1

    print()
    print(f"=== 汇总 ===")
    print(f"成功: {success_count}/{len(record_types)}，失败/无记录: {fail_count}/{len(record_types)}")
    print()
    print("JSON 结果:")
    print(json.dumps(results, ensure_ascii=False, indent=2))
    return results

if __name__ == "__main__":
    domain = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    test_dns(domain)
