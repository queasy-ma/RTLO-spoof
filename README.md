Unicode RTLO (Right-to-Left Override) 是一种巧妙的文件名欺骗技术,利用Unicode双向文本显示特性来伪装文件扩展名。

## 技术原理

**Unicode双向文本控制字符:**

- **U+202E (RLO)** - Right-to-Left Override,强制后续文本从右向左显示
- **U+202D (LRO)** - Left-to-Right Override,强制从左向右显示
- **U+202C (PDF)** - Pop Directional Formatting,恢复正常方向

这些字符最初是为了支持阿拉伯语、希伯来语等从右向左书写的语言。



**实际文件名构造:**

```python
# 示例1: 伪装成PDF
filename = "invoice\u202Efdp.exe"
# 显示: invoiceexe.pdf
# 实际: invoice[RTLO]fdp.exe

# 示例2: 伪装成图片
filename = "photo\u202Egnp.scr"  
# 显示: photoscr.png
# 实际: photo[RTLO]gnp.scr

# 示例3: 伪装成Word文档
filename = "report\u202Excod.exe"
# 显示: reportexe.docx
# 实际: report[RTLO]xcod.exe
```



脚本支持给文件插入RLO ，已实现伪造成正常的文件，如pdf、png

### 示例用法:

```

  # 重命名文件,伪装为PDF
  python rtlo_gen.py -f malware.exe -e pdf

  # 复制文件到新目录,伪装为图片
  python rtlo_gen.py -f payload.exe -e jpg -o ./output -c

  # 分析现有RTLO文件
  python rtlo_gen.py -a suspicious_file.exe

  # 批量处理
  python rtlo_gen.py -b ./samples -e pdf -o ./output
```

