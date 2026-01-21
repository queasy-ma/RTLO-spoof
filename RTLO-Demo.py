#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RTLO文件名生成器
用途: 安全研究、恶意样本分析、防御测试
警告: 仅用于授权的安全测试环境
"""

import os
import sys
import shutil
import argparse
from pathlib import Path


class RTLOGenerator:
    """RTLO文件名生成器"""

    def __init__(self):
        # Unicode双向控制字符
        self.RTLO = '\u202e'  # Right-to-Left Override
        self.LRO = '\u202d'  # Left-to-Right Override
        self.PDF = '\u202c'  # Pop Directional Formatting

    def generate_rtlo_filename(self, original_file, fake_extension, insert_position=None):
        """
        生成RTLO欺骗文件名

        参数:
            original_file: 原始文件路径
            fake_extension: 伪装的扩展名 (如 'pdf', 'docx')
            insert_position: RTLO插入位置 (None=自动计算)

        返回:
            新文件名
        """
        filepath = Path(original_file)

        if not filepath.exists():
            raise FileNotFoundError(f"文件不存在: {original_file}")

        # 获取原始文件信息
        base_name = filepath.stem  # 不含扩展名的文件名
        real_ext = filepath.suffix  # 真实扩展名 (包含点号)

        # 处理fake_extension (确保不含点号)
        fake_extension = fake_extension.lstrip('.')

        # 反转伪装扩展名
        reversed_fake_ext = fake_extension[::-1]

        # 构造新文件名
        if insert_position is None:
            # 默认在文件名末尾插入RTLO
            new_filename = f"{base_name}{self.RTLO}{reversed_fake_ext}{real_ext}"
        else:
            # 在指定位置插入RTLO
            new_filename = (
                    base_name[:insert_position] +
                    self.RTLO +
                    reversed_fake_ext +
                    real_ext
            )

        return new_filename

    def rename_file(self, original_file, fake_extension, backup=True, insert_position=None):
        """
        重命名文件,插入RTLO字符

        参数:
            original_file: 原始文件路径
            fake_extension: 伪装的扩展名
            backup: 是否创建备份
            insert_position: RTLO插入位置

        返回:
            (新文件路径, 原始文件名, 新文件名)
        """
        filepath = Path(original_file)
        directory = filepath.parent
        original_name = filepath.name

        # 生成新文件名
        new_filename = self.generate_rtlo_filename(
            original_file,
            fake_extension,
            insert_position
        )

        new_filepath = directory / new_filename

        # 检查目标文件是否已存在
        if new_filepath.exists():
            raise FileExistsError(f"目标文件已存在: {new_filepath}")

        # 创建备份
        if backup:
            backup_path = filepath.with_suffix(filepath.suffix + '.backup')
            shutil.copy2(filepath, backup_path)
            print(f"[备份] {backup_path}")

        # 重命名文件
        filepath.rename(new_filepath)

        return new_filepath, original_name, new_filename

    def copy_with_rtlo(self, source_file, dest_dir, fake_extension, insert_position=None):
        """
        复制文件并重命名为RTLO文件名

        参数:
            source_file: 源文件路径
            dest_dir: 目标目录
            fake_extension: 伪装的扩展名
            insert_position: RTLO插入位置

        返回:
            新文件路径
        """
        source_path = Path(source_file)
        dest_path = Path(dest_dir)

        if not source_path.exists():
            raise FileNotFoundError(f"源文件不存在: {source_file}")

        if not dest_path.exists():
            dest_path.mkdir(parents=True, exist_ok=True)

        # 生成新文件名
        new_filename = self.generate_rtlo_filename(
            source_file,
            fake_extension,
            insert_position
        )

        new_filepath = dest_path / new_filename

        # 复制文件
        shutil.copy2(source_path, new_filepath)

        return new_filepath

    def analyze_filename(self, filename):
        """
        分析文件名,显示详细信息

        参数:
            filename: 文件名或路径
        """
        if os.path.isfile(filename):
            filename = os.path.basename(filename)

        print("\n" + "=" * 60)
        print(f"文件名分析: {filename}")
        print("=" * 60)

        # 显示每个字符
        print("\n字符详情:")
        for i, char in enumerate(filename):
            code_point = ord(char)

            # 标记特殊字符
            special = ""
            if char == self.RTLO:
                special = " ← RTLO (Right-to-Left Override)"
            elif char == self.LRO:
                special = " ← LRO (Left-to-Right Override)"
            elif char == self.PDF:
                special = " ← PDF (Pop Directional Formatting)"
            elif code_point < 32 or code_point == 127:
                special = " ← 控制字符"

            print(f"  [{i:2d}] '{char}' = U+{code_point:04X}{special}")

        # 检测RTLO
        if self.RTLO in filename:
            rtlo_index = filename.index(self.RTLO)
            print(f"\n[警告] 在位置 {rtlo_index} 检测到RTLO字符!")
            print(f"  RTLO之前: {repr(filename[:rtlo_index])}")
            print(f"  RTLO之后: {repr(filename[rtlo_index + 1:])}")

        # 显示扩展名
        _, ext = os.path.splitext(filename)
        print(f"\n真实扩展名: {ext}")

        # 标记后的文件名
        clean_name = filename.replace(self.RTLO, '[RTLO]')
        clean_name = clean_name.replace(self.LRO, '[LRO]')
        clean_name = clean_name.replace(self.PDF, '[PDF]')
        print(f"标记后: {clean_name}")

        # 字节序列
        print(f"\nUTF-8字节: {filename.encode('utf-8').hex(' ')}")
        print(f"UTF-16LE字节: {filename.encode('utf-16le').hex(' ')}")

    def suggest_fake_extensions(self, real_extension):
        """
        根据真实扩展名建议合适的伪装扩展名

        参数:
            real_extension: 真实扩展名

        返回:
            伪装扩展名列表
        """
        suggestions = {
            '.exe': ['pdf', 'docx', 'xlsx', 'jpg', 'png', 'txt'],
            '.scr': ['mp4', 'avi', 'jpg', 'png', 'gif'],
            '.bat': ['txt', 'log', 'cfg', 'ini'],
            '.com': ['pdf', 'doc', 'jpg'],
            '.pif': ['txt', 'jpg', 'png'],
            '.vbs': ['txt', 'log', 'js'],
            '.js': ['txt', 'json', 'cfg'],
        }

        real_extension = real_extension.lower()
        return suggestions.get(real_extension, ['pdf', 'txt', 'jpg'])


def print_banner():
    """打印工具横幅"""
    banner = """
╔═══════════════════════════════════════════════════════════╗
║          RTLO文件名生成器 v1.0                            ║
║          用于安全研究和防御测试                            ║
║          警告: 仅在授权环境中使用                          ║
╚═══════════════════════════════════════════════════════════╝
    """
    print(banner)


def main():
    """主函数"""
    parser = argparse.ArgumentParser(
        description='RTLO文件名生成器 - 用于安全研究',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例用法:
  # 重命名文件,伪装为PDF
  python rtlo_gen.py -f malware.exe -e pdf

  # 复制文件到新目录,伪装为图片
  python rtlo_gen.py -f payload.exe -e jpg -o ./output -c

  # 分析现有RTLO文件
  python rtlo_gen.py -a suspicious_file.exe

  # 批量处理
  python rtlo_gen.py -b ./samples -e pdf -o ./output
        """
    )

    parser.add_argument('-f', '--file', help='目标文件路径')
    parser.add_argument('-e', '--extension', help='伪装的扩展名 (如: pdf, docx, jpg)')
    parser.add_argument('-o', '--output', help='输出目录 (用于复制模式)')
    parser.add_argument('-c', '--copy', action='store_true', help='复制模式 (不重命名原文件)')
    parser.add_argument('-b', '--backup', action='store_true', default=True, help='创建备份 (默认开启)')
    parser.add_argument('-p', '--position', type=int, help='RTLO插入位置 (默认自动)')
    parser.add_argument('-a', '--analyze', help='分析文件名中的RTLO字符')
    parser.add_argument('--batch', help='批量处理目录')
    parser.add_argument('--suggest', help='根据文件建议伪装扩展名')

    args = parser.parse_args()

    print_banner()

    generator = RTLOGenerator()

    # 分析模式
    if args.analyze:
        generator.analyze_filename(args.analyze)
        return

    # 建议模式
    if args.suggest:
        filepath = Path(args.suggest)
        suggestions = generator.suggest_fake_extensions(filepath.suffix)
        print(f"\n文件: {args.suggest}")
        print(f"真实扩展名: {filepath.suffix}")
        print(f"建议伪装为: {', '.join(suggestions)}")
        return

    # 批量处理模式
    if args.batch:
        if not args.extension:
            print("[错误] 批量模式需要指定 -e 伪装扩展名")
            return

        batch_dir = Path(args.batch)
        output_dir = Path(args.output) if args.output else batch_dir / 'rtlo_output'

        if not batch_dir.exists():
            print(f"[错误] 目录不存在: {args.batch}")
            return

        output_dir.mkdir(exist_ok=True)

        print(f"\n[批量处理]")
        print(f"源目录: {batch_dir}")
        print(f"输出目录: {output_dir}")
        print(f"伪装扩展名: {args.extension}")
        print()

        count = 0
        for file in batch_dir.glob('*'):
            if file.is_file() and not file.name.startswith('.'):
                try:
                    new_path = generator.copy_with_rtlo(
                        file,
                        output_dir,
                        args.extension,
                        args.position
                    )
                    print(f"[✓] {file.name} -> {new_path.name}")
                    count += 1
                except Exception as e:
                    print(f"[✗] {file.name}: {e}")

        print(f"\n完成! 共处理 {count} 个文件")
        return

    # 单文件处理模式
    if not args.file:
        parser.print_help()
        return

    if not args.extension:
        print("[错误] 请使用 -e 指定伪装扩展名")
        return

    try:
        if args.copy and args.output:
            # 复制模式
            new_path = generator.copy_with_rtlo(
                args.file,
                args.output,
                args.extension,
                args.position
            )

            print(f"\n[成功] 文件已复制并重命名")
            print(f"源文件: {args.file}")
            print(f"新文件: {new_path}")

        else:
            # 重命名模式
            new_path, orig_name, new_name = generator.rename_file(
                args.file,
                args.extension,
                args.backup,
                args.position
            )

            print(f"\n[成功] 文件已重命名")
            print(f"原文件名: {orig_name}")
            print(f"新文件名: {new_name}")
            print(f"新路径: {new_path}")

        # 显示分析
        print("\n" + "-" * 60)
        generator.analyze_filename(new_path.name)

        # 安全提示
        print("\n" + "!" * 60)
        print("安全提示:")
        print("1. 此文件仅用于授权的安全测试环境")
        print("2. 真实扩展名仍然是原始扩展名")
        print("3. 杀毒软件和文件系统能正确识别真实扩展名")
        print("4. 欺骗仅发生在GUI显示层面")
        print("!" * 60)

    except Exception as e:
        print(f"\n[错误] {e}")
        sys.exit(1)


if __name__ == '__main__':
    main()