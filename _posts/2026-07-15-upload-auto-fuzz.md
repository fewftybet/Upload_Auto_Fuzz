---
title: 'Upload Auto Fuzz：文件上传漏洞自动化 Fuzz 测试工具实践'
date: 2026-07-15 23:30:00 +0800
categories: [Web 安全, 工具实践]
tags: [文件-upload, Fuzz 测试, 漏洞挖掘, upload-labs, 渗透测试]
author: Diger_Young
toc: true
---

## 背景介绍

文件上传漏洞是 Web 安全中最常见的攻击面之一。传统手工测试需逐一尝试不同绕过手法，效率低下且覆盖面不全。Upload Auto Fuzz 通过 16 种内置绕过策略，从原始 HTTP 请求智能生成变异 Payload 并批量测试，结合靶场全局文件包含漏洞（`/include.php`）链式利用，将单次测试从数小时压缩到分钟级。

## 采用方案

工具采用 Python + requests 实现，核心架构为策略模式 + 工厂模式。主要模块：`core/factory.py`（Payload 生成调度）、`strategies/`（16 种绕过策略）、`analysis/analyzer.py`（智能基线对比分析）、`http/sender.py`（请求发送）。

**新增策略：**

- **save_name**（`strategies/save_name.py`）：Pass-19/20 使用 `$_POST['save_name']` 控制最终文件名，策略在 multipart 体中注入 `save_name` 字段
- **save_path**（`strategies/save_path.py`）：Pass-11 使用 `$_GET['save_path']` 控制保存路径，配合文件包含利用

**文件包含链式利用**（`include_bypass.py`）：靶场 `/include.php?file=` 存在文件包含漏洞，可执行任意上传文件中的 PHP 代码，不受扩展名限制。

## 使用方法

```bash
pip install -r requirements.txt
python main.py                                       # 默认全策略扫描
python main.py --enable-strategies save_name         # 仅用 save_name 策略
python include_bypass.py                             # Pass-11/18 链式利用
python include_bypass.py --level 11                  # 仅测试 Pass-11
```

支持 16 种 Fuzz 策略：后缀绕过、Content-Disposition 变异、Content-Type 伪造、大小写变换、双扩展名、空字节注入、特殊字符、编码绕过、WAF 绕过、Magic Bytes、Windows/Linux 特性、配置文件上传、WebShell 内容变异、save_name POST 参数绕过、save_path GET 参数绕过。

## 具体效果

在 upload-labs 靶场（Docker + Linux）上进行全策略扫描测试，结合文件包含链式利用。

**全策略测试结果：**

| 关卡 | 漏洞类型 | 策略 | 有效性 | 利用方式 |
|------|----------|------|--------|----------|
| Pass-02 | MIME 绕过 | content_type | 1.5% | include 包含 |
| Pass-03 | 等价扩展名 | suffix | **36.9%** | include 包含 |
| Pass-04 | .htaccess | config_files, suffix | **34.8%** | include 包含 |
| Pass-05 | .user.ini | config_files, suffix | **36.8%** | include 包含 |
| Pass-06 | 大小写绕过 | case_variation, suffix | **35.7%** | include 包含 |
| Pass-07~10 | Windows 截断 | — | — | Windows 专属（跳过）|
| **Pass-11** | 白名单+save_path | save_path+include | **✅** | include 包含 |
| Pass-12~13 | %00 截断 | — | — | 需旧版 PHP（跳过）|
| Pass-14 | 文件头标识 | magic_bytes | 2.5% | include 包含 |
| Pass-15 | getimagesize() | magic_bytes | 2.5% | include 包含 |
| Pass-16 | 二次渲染 | magic_bytes | 100% | include 包含 |
| Pass-17 | 二次渲染 | suffix, magic_bytes | 6.0% | include 包含 |
| **Pass-18** | MyUpload 白名单 | include 链式 | **✅** | include 包含 |
| **Pass-19** | 黑名单绕过 | save_name | **87%** | include 包含 |
| **Pass-20** | MIME+文件名 | save_name | **19%** | include 包含 |

**Pass-11 绕过详解：**
- `?save_path=../upload` 控制上传目录为根目录下 upload/
- 上传含 PHP 代码的 `test.jpg`（`file_put_contents("shell.php", ...)`）
- `include.php?file=upload/<timestamp>.jpg` 包含执行，创建持久化 shell.php

**Pass-18 绕过详解：**
- 白名单（无 PHP）内上传 `cmd.txt` 含 PHP 代码
- `include.php?file=upload<timestamp>.txt` 包含执行
- PHP 代码 `file_put_contents` 创建 shell.php 后门
- `http://target/shell.php`（密码: pass）

**Pass-19 save_name 策略：**
- `save_name=shell.pHp`：利用黑名单 `in_array` 大小写敏感
- `save_name=shell.phar`：使用黑名单外可执行扩展名
- `save_name=shell.php.jpg`：双扩展名，`pathinfo()` 取最后一段绕过

**Pass-20 save_name 策略：**
- `save_name=shell.php.jpg`：`explode('.', strtolower)` 后 `end()` 取 `.jpg` 过白名单

**核心发现：** 利用靶场全局 `/include.php` 文件包含漏洞，可将任意后缀上传文件作为 PHP 执行，不受扩展名限制，大幅提升通关率。Pass-03/04/05/06 纯策略成功率超 30%；Pass-11/18/19/20 通过新增策略+链式利用实现完整突破。

> 作者：Diger_Young · 工具版本：v2.0.0 · 靶场：[upload-labs](https://github.com/c0ny1/upload-labs)
