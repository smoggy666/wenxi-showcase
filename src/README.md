# 源码范围与离线运行

| 文件 | 内容及完整性 |
| --- | --- |
| [tcp.py](tcp.py) | 原工程的完整教学核验模块，使用 Python 标准库。可独立输入题目、答案和解释。 |
| [build_messages.py](build_messages.py) | 原冻结评测的完整消息组装函数。实际组装依赖私有 Prompt、协议目录及案例输入，仓库提供代码阅读。 |
| [learning-evidence.md](learning-evidence.md) | 作答提交、学习证据和知识地图展示的原工程选段。片段依赖各自的应用上下文。 |

## 运行独立核验示例

使用 Python 3.13，在展示仓库根目录执行以下命令。示例使用自编的教学问句，无需安装依赖或设置环境变量。

```sh
python -B -c "from src.tcp import evaluate; print(evaluate('TCP数据长度是否包含首部？', 'TCP数据长度不含首部', '')['evaluation'])"
```

预期显示 `正确`。应用级 FastAPI 入口、数据库、完整前端、模型供应商适配和运行配置留在原私有工程。本仓库的验证范围为独立核验模块和代码阅读。
