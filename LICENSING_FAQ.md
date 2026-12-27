# Shilu licensing FAQ · 许可常见问题

Shilu uses **GNU AGPL-3.0-only**. The [license text](LICENSE) controls. This guide explains common cases and grants no exceptions. For a product-specific assessment, consult qualified counsel.

## Can I use Shilu in my IDE for private or paid work?

Yes. Running the unmodified program locally is permitted. Connecting an independent IDE to a local Shilu process over stdio MCP does not by itself require publishing your IDE, client project, chat history or database. Code or other output that incorporates covered material may carry its own obligations. See sections 0 and 2.

## Can I change my own copy?

You can modify and run a private copy on your own machine. If other people receive copies or interact with your modified version over a network, check the separate obligations below.

## What if I offer my modified version as a service?

Under section 13, if your modified version supports remote network interaction, prominently offer **every user interacting with it remotely** free access to the Corresponding Source of the version they use, through a network server using a customary download method. This can apply even when nobody downloads your binary, including on a private network. Charging for the service does not remove the obligation.

A visible “Source for this version” link to a matching archive is one practical approach. Include your changes and the scripts needed to build, install, run and modify the covered work (section 1). A link to an unchanged upstream release will miss your changes. Keep credentials and user data out of the archive.

Section 13 specifically addresses modifications. For an unchanged server, separately consider whether you distribute copies or combine Shilu with other code. Process boundaries and protocol names alone cannot settle whether two components form one covered work.

## What if I ship a binary, container or fork?

Sections 4–6 apply when you convey copies, including unchanged binaries. Keep the license and required notices, mark changes and dates where applicable, license covered modifications under the required terms and meet the Corresponding Source requirements for your distribution method. For downloadable binaries, one option under section 6(d) is equivalent access to the matching source from the same place at no extra charge.

## 中文速读

- **个人和公司开发者**可以在本机运行 Shilu，用 IDE 通过 stdio MCP 调用独立进程。仅凭这种使用方式，无须公开自己的项目、聊天记录或数据库。输出中如果包含受许可保护的代码，要另行判断。
- **只在本机自用的修改**可以保留在本地。把副本交给别人，或让别人通过网络使用修改版，分别要看下列条件。
- **让用户通过网络使用修改版**时，按第 13 条，应在显眼位置向每位远程交互用户提供免费取得该运行版本对应源码的途径。即使不分发二进制、服务不收费或只走内网，也可能适用。可在服务中放一个指向对应源码包的链接，包含改动和必要的构建、安装、运行及修改脚本。只链接未修改的上游版本不够。不要把用户数据或密钥打进去。
- **分发二进制、容器或分支**请核对第 4–6 条。即使分发原版，也要履行适用的许可、声明和对应源码义务。独立客户端和深度集成的产品是否构成同一作品，需要结合实际设计判断。

以仓库 [LICENSE](LICENSE) 为准。本文仅作说明，不提供额外许可或个案法律意见。另见 [SPDX 对 AGPL-3.0-only 的收录](https://spdx.org/licenses/AGPL-3.0-only.html)。
