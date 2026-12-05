# LUKS1 旧版头 → 统一 Metadata 字段溯源分析

> 面向取证人员：解释 `dissect.fve` 在把 **LUKS1 二进制头**转换为与 LUKS2 JSON 同构的**统一 `Metadata` 模型**时，报告中每个字段究竟来自磁盘字节、由磁盘值变换而来，还是解析器合成/占位。
>
> - 分析仓库：`/srv/fb2/mei8085/0822-dissect-fve-6-b130bd8e`（`dissect.fve`）
> - 代码基线：分支 `task/822`，提交 `0b3caf2`（工作区干净）
> - 核心代码：`dissect/fve/luks/metadata.py`（统一模型与 LUKS1 映射）、`dissect/fve/luks/luks.py`（解析与解锁）、`dissect/fve/luks/c_luks.py`（磁盘结构定义）
> - 实证材料：仓库自带 LUKS1 夹具 `tests/_data/luks1/aes-ecb.bin.gz`、`tests/_data/luks1/sha1.bin.gz`，以及 `tests/luks/test_luks.py`、`tests/luks/test_metadata.py`
> - 文档中所有行号均对应该提交下的文件；实证数值均由本仓库代码直接解析夹具得到，复现命令见附录 A。

---

## 1. 结论速览

1. **转换入口是唯一的**：`LUKS.__init__` 识别出 `version == 1` 后调用 `Metadata.from_luks1_header(header)`（`dissect/fve/luks/luks.py:72-74`；映射函数在 `dissect/fve/luks/metadata.py:172-236`）。该函数是一个**纯字段映射**：不读 JSON、不做密码学运算、不校验头校验和（LUKS1 格式本身也没有头校验和），因此**生成这份报告不需要口令**。

2. **报告字段分四类来源**（下文逐字段给出源码行与磁盘偏移）：
   - **【磁盘直读】**：`keyBytes`、各槽 `passwordIterations`/`passwordSalt`/`keyMaterialOffset`/`stripes`、全局 `mkDigest`/`mkDigestSalt`/`mkDigestIterations`、`payloadOffset`、`cipherName`/`cipherMode`/`hashSpec`、`uuid`（UUID 在 `LUKS` 对象上，**不在 `Metadata` 模型内**）。cstruct 以大端解析（`c_luks.py:122`）。
   - **【磁盘值变换】**：扇区偏移 ×512 成字节偏移；`cipherName + "-" + cipherMode` 规范化成 dm-crypt 规格串（如 `aes-ecb`）；`hashSpec` 去 NUL 后作为各哈希字段；`area.size = keyBytes × stripes`；dict 键取 `keyblock` 数组下标；`digest.keyslots` 由已映射槽号派生。
   - **【解析器合成/格式常量】**：所有 `type` 标签（`"luks1"`/`"raw"`/`"pbkdf2"`/`"crypt"`）、`config.json_size=0`、`digests[0]`/`segments[0]` 的固定 id、`digest.segments=[0]`、`segment.iv_tweak=0`、`segment.sector_size=512`、`segment.size="dynamic"` 哨兵、空 `tokens={}`，以及所有 `None` 占位字段。这些值在 LUKS1 磁盘上**没有对应字节**。
   - **【磁盘存在但不进统一报告】**：被判定停用的密钥槽整个 `keyblock`（含 `active` 状态字、迭代数、盐、偏移、stripes 残留）在映射循环中被 `continue` 丢弃；`active` 原值本身也不写入模型；`uuid` 只保存在 `LUKS.uuid`。

3. **启用/停用槽映射的关键事实（取证必须注意）**：映射循环的唯一过滤谓词是
   ```python
   if block.active == c_luks.LUKS_KEY_DISABLED:   # 0x0000DEAD
       continue
   ```
   （`metadata.py:183-185`）。即：**只有状态字恰好等于 `0x0000DEAD` 的槽被省略；其余一切值——包括规范的启用魔数 `0x00AC71F3`、仓库头文件里保留的旧值 `0x0000CAFE`/`0x00000000`，乃至损坏/未知字——都会被当作启用槽写入报告**。代码并不校验 `active == LUKS_KEY_ENABLED`。在两个真实夹具上，槽 0 为 `0x00AC71F3`，槽 1–7 为 `0x0000DEAD`，故报告只有 `keyslots = {0: …}`、`digests[0].keyslots = [0]`。

4. **统一模型没有"停用槽"的表达位**：`Keyslot` 数据类无状态字段（`metadata.py:112-122`），槽状态只能通过"该下标键是否存在"间接体现；dict 键保持物理槽号、稀疏不重排。若取证需要枚举/报告被杀死（killed）的槽及其残留参数，**必须直接解析原始 `luks_phdr.keyblock[0..7]`（头偏移 208 起，每块 48 字节）**，`Metadata` 不提供这些信息。

5. **代码可证明的边界**：本文的字段级数据流、过滤谓词行为、偏移换算与夹具上的端到端解密均有源码与测试支撑（两个 LUKS1 用例 `2 passed`，用口令 `password` 成功恢复 VMK 并解密出测试已知明文）。代码**不能**证明镜像合法、不能复刻 cryptsetup 的完整槽状态机、不能从 `Metadata` 恢复被省略槽、不能保证 `"dynamic"` 大小等于原始磁盘容量（它在打开时取**被解析流**长度减载荷偏移；截断镜像会得到截断后的大小），且仓库内不存在 `Metadata` 的 JSON 序列化器——报告的最终字段渲染（hex/base64、是否含 UUID）由下游工具决定。

---

## 2. 分析材料与验证方法

| 材料 | 路径 | 在本分析中的作用 |
|---|---|---|
| 统一 Metadata 模型 + LUKS1 映射 | `dissect/fve/luks/metadata.py` | 报告字段的定义与全部 LUKS1 赋值逻辑 |
| LUKS 解析/解锁/打开 | `dissect/fve/luks/luks.py` | 头识别、版本分派、UUID、映射调用方、字段的消费方式 |
| 磁盘结构 C 定义 | `dissect/fve/luks/c_luks.py` | LUKS1 头/密钥块的字段、偏移、宽度、状态魔数、字节序 |
| AF 合并 | `dissect/fve/luks/af.py` | 证明 `stripes`/`hash`/`area.size` 在解密链路中的实际语义 |
| 透明解密流 | `dissect/fve/crypto/dmcrypt.py` | 证明 `size="dynamic"`、`offset`、`iv_tweak`、`sector_size` 的运行时语义 |
| 密码规格解析 | `dissect/fve/crypto/__init__.py` | 证明 `encryption` 字符串如何被解释、默认值是什么 |
| LUKS1 夹具 ×2 | `tests/_data/luks1/{aes-ecb,sha1}.bin.gz` | 真实 cryptsetup 风格 LUKS1 镜像（gzip 压缩） |
| 测试 | `tests/luks/test_luks.py`、`tests/luks/test_metadata.py` | 端到端正确性与统一模型 JSON 形状的基准 |

验证手段：

- 用仓库自带 cstruct 直接解析两个夹具的原始头，逐字段转储（数值见 §8）；
- 调用 `LUKS(...)` 与 `Metadata.from_luks1_header(...)` 转储完整映射结果；
- 运行 `python -m pytest tests/luks/test_luks.py -k luks1 -q` → **2 passed**；`tests/luks/test_metadata.py` → **1 passed**；
- 构造合成 8 槽头（覆盖全部状态魔数与未知字）验证过滤谓词的精确行为（§5.3）；
- 用原始字节偏移交叉核对 cstruct 偏移表。

---

## 3. LUKS1 磁盘头的代码事实

### 3.1 结构布局（`c_luks.py:57-75`，cstruct 大端 `endian=">"`，`c_luks.py:122`）

`luks_phdr` 总大小 **1024 字节**，字段绝对偏移如下（偏移由 cstruct 自省并经原始字节核对）：

| 绝对偏移 | 长度(字节) | 磁盘字段 | 类型 | 说明 |
|---:|---:|---|---|---|
| `0` | 6 | `magic` | `char[6]` | `LUKS\xba\xbe`（`LUKS_MAGIC`，`c_luks.py:124`） |
| `6` | 2 | `version` | `uint16` | LUKS1 = `1` |
| `8` | 32 | `cipherName` | `char[32]` | NUL 填充 ASCII，如 `aes` |
| `40` | 32 | `cipherMode` | `char[32]` | NUL 填充，如 `ecb`；也可含 `cbc-essiv:sha256` 等 |
| `72` | 32 | `hashSpec` | `char[32]` | 如 `sha256`/`sha1`，全头唯一哈希规格 |
| `104` | 4 | `payloadOffset` | `uint32` | 载荷起始，**单位 512 字节扇区** |
| `108` | 4 | `keyBytes` | `uint32` | 卷主密钥（VMK/MK）长度，字节 |
| `112` | 20 | `mkDigest` | `char[20]` | MK 的 PBKDF2 摘要（固定 20 字节，注释 `// since SHA1`，`c_luks.py:10`） |
| `132` | 32 | `mkDigestSalt` | `char[32]` | MK 摘要盐 |
| `164` | 4 | `mkDigestIterations` | `uint32` | MK 摘要 PBKDF2 迭代数 |
| `168` | 40 | `uuid` | `char[40]` | NUL 填充 UUID 字符串 |
| `208` | 384 | `keyblock[8]` | `luks_keyblock[8]` | 8 个固定密钥槽，每块 48 字节（`LUKS_NUMKEYS=8`，`c_luks.py:13`） |
| `592` | 432 | `_padding` | `char[432]` | 填充至 1024 字节（`c_luks.py:74`） |

第 `i` 个密钥块位于 **`208 + 48*i`**，内部布局（`c_luks.py:45-55`）：

| 块内偏移 | 长度 | 字段 | 类型 | 说明 |
|---:|---:|---|---|---|
| `+0` | 4 | `active` | `uint32` | 槽状态魔数（见 §5.1） |
| `+4` | 4 | `passwordIterations` | `uint32` | 口令→槽密钥的 PBKDF2 迭代数 |
| `+8` | 32 | `passwordSalt` | `char[32]` | 槽 PBKDF2 盐 |
| `+40` | 4 | `keyMaterialOffset` | `uint32` | 该槽密钥材料在卷上的偏移，**单位 512 字节扇区**（相对卷首） |
| `+44` | 4 | `stripes` | `uint32` | AF 分割条纹数（标准值 `4000`，`LUKS_STRIPES`，`c_luks.py:28`） |

> 结构定义注释明确：所有整数按网络字节序（大端）存储并需转换（`c_luks.py:42`）；偏移以扇区计。密钥材料区不在 1024 字节头内——夹具中槽 0 的 `keyMaterialOffset=8` 扇区即字节 `4096`（`LUKS_ALIGN_KEYSLOTS=4096`，`c_luks.py:37`）。

### 3.2 头识别与版本分派（`luks.py:242-262`、`luks.py:32-92`）

- `find_luks_headers()` 在偏移 0 读 6 字节魔数：LUKS1 与 LUKS2 **共用** `LUKS\xba\xbe`（`LUKS2_MAGIC_1ST`，`c_luks.py:125`），随后读 `version` 得到 `1` 或 `2`（`luks.py:250-252`）。
- 再在一组固定候选偏移（`0x4000…0x400000`，`c_luks.py:128-138`）搜索 LUKS2 副头魔数 `SKUL\xba\xbe`（`c_luks.py:126`）；LUKS1 镜像不会命中。
- `version == 1` 时用 `c_luks.luks_phdr` 解析（`luks.py:42-43`、`49-52`），并在 `luks.py:72-74` 执行：
  ```python
  if self.header.version == 1:
      self.metadata = Metadata.from_luks1_header(self.header)
  ```
- LUKS2 走 JSON 路径（`Metadata.from_json`，`luks.py:82-89`），与本分析的 LUKS1 适配路径产出**同一个 `Metadata` 数据类**——这就是"统一 Metadata"的含义：LUKS1 二进制头被**逆向适配**成 LUKS2 JSON 元数据的同构对象（对比 `tests/luks/test_metadata.py:6-48` 中手写的 LUKS2 JSON 形状）。

---

## 4. 统一 Metadata 模型与转换数据流

`Metadata` 是五个容器的聚合（`metadata.py:163-169`）：

```
Metadata
├── config:    Config            # LUKS2 JSON 的 config 块
├── keyslots:  dict[int, Keyslot]# 键=槽 id；LUKS1 中=keyblock 数组下标
├── digests:   dict[int, Digest] # LUKS1 固定只有 id 0
├── segments:  dict[int, Segment]# LUKS1 固定只有 id 0
└── tokens:    dict[int, Token]  # LUKS1 恒为空 {}
```

LUKS1 映射的数据流（`metadata.py:172-236`）：

```
luks_phdr (cstruct, 大端)
  ├─ cipherName[32] ─┐
  ├─ cipherMode[32] ─┼─ rstrip(NUL).decode() + "-".join ─→ cipher_spec ─→ KeyslotArea.encryption
  │                  │                                              └→ Segment.encryption
  ├─ hashSpec[32] ───┴─ rstrip(NUL).decode() ─→ hash_spec ─→ KeyslotKdf.hash / KeyslotAf.hash / Digest.hash
  ├─ keyBytes(u32 @108) ─────────────────────→ Keyslot.key_size / KeyslotArea.key_size
  ├─ payloadOffset(u32 @104) ×512 ───────────→ Segment.offset
  ├─ mkDigest[20] @112 ──────────────────────→ Digest.digest
  ├─ mkDigestSalt[32] @132 ───────────────────→ Digest.salt
  ├─ mkDigestIterations @164 ────────────────→ Digest.iterations
  └─ keyblock[8] @208:
       for idx, block:
         if block.active == 0x0000DEAD: skip          # 停用槽：整体不进模型
         否则 keyslots[idx] = Keyslot(
             area.offset = block.keyMaterialOffset × 512
             area.size   = header.keyBytes × block.stripes
             kdf.salt/iterations = block.passwordSalt / block.passwordIterations
             af.stripes  = block.stripes
             …其余为常量标签或 None)
  digests[0].keyslots = list(keyslots.keys())          # 派生关联
  digests[0].segments = [0]                            # 常量链接
  segments[0].size = "dynamic"; iv_tweak=0; sector_size=512   # 合成/约定常量
  tokens = {}
```

映射完成后，这些字段被解锁/解密链路**按统一语义消费**，从而证明映射不是"只写不读"的装饰：

- 口令派生：`derive_passphrase_key()` 按 `keyslot.kdf.type` 分派 PBKDF2/Argon2，PBKDF2 的 `dklen = keyslot.key_size`（`luks.py:224-239`，LUKS1 走 `luks.py:234`）。
- 槽密钥材料读取与 AF 合并：`_unlock_volume_key()` 用 `area.offset` 定位、读取 `key_size × af.stripes` 字节，用 `area.encryption` + `area.key_size*8` 建密文，解密后 `af.merge(...)`（`luks.py:157-170`；AF 算法见 `af.py:39-52`）。
- VMK 校验：`_verify_volume_key()` 用 `digest.hash/salt/iterations` 对恢复出的 VMK 做 PBKDF2，输出长度取 `len(digest.digest)`（LUKS1 即 20），与磁盘 `mkDigest` 常量时间相等比较由 `==` 完成（`luks.py:172-181`）。
- 数据解密：`open()` 把 `segment.encryption`、活动槽 `key_size*8`、`segment.offset/size/iv_tweak/sector_size` 交给 `CryptStream`（`luks.py:203-221`；`dmcrypt.py:25-51`）。

---

## 5. 启用与停用密钥槽的映射（重点）

### 5.1 磁盘上的槽状态字

`c_luks.py:22-26` 定义了四个状态常量：

| 常量 | 值 | 仓库中的语义注释/命名 | 映射代码是否引用 |
|---|---:|---|---|
| `LUKS_KEY_DISABLED_OLD` | `0x00000000` | 旧版停用 | **否**（全仓 grep 仅出现在定义处） |
| `LUKS_KEY_ENABLED_OLD` | `0x0000CAFE` | 旧版启用 | **否** |
| `LUKS_KEY_DISABLED` | `0x0000DEAD` | 当前停用 | **是**，`metadata.py:184` 唯一过滤条件 |
| `LUKS_KEY_ENABLED` | `0x00AC71F3` | 当前启用 | **否**（映射不校验它） |

### 5.2 映射规则

```python
# metadata.py:183-213
for idx, block in enumerate(header.keyblock):
    if block.active == c_luks.LUKS_KEY_DISABLED:
        continue
    keyslots[idx] = Keyslot(type="luks1", key_size=header.keyBytes, ...)
...
digests[0] = Digest(..., keyslots=list(keyslots.keys()), segments=[0], ...)
```

规则可精确表述为：

1. 遍历固定 8 槽数组，**数组下标 `idx`（0–7）直接成为统一模型 `keyslots` 的键**——与 LUKS1 物理槽号一一对应，不重新编号。
2. `active == 0x0000DEAD` → 该槽**不产生任何 `Keyslot` 条目**，其全部字段（含状态字本身）不进入 `Metadata`。
3. `active != 0x0000DEAD` → 该槽以完整映射写入 `keyslots[idx]`。代码**不要求** `active == 0x00AC71F3`。
4. `Digest.keyslots` 不是磁盘字段，而是映射后 `keyslots` 键的快照列表；因此报告里的"摘要覆盖哪些槽"完全由上述谓词的结果决定。
5. 解锁时若无显式 `keyslot` 提示，遍历的就是 `metadata.keyslots.items()`（`luks.py:126-128`）——被省略的槽永远不会被尝试；若调用方显式传入被省略的槽号，`metadata.keyslots[keyslot]` 抛 `KeyError`（`luks.py:127`）。

### 5.3 谓词行为的实证（夹具 + 合成探针）

**两个仓库夹具的原始状态字**（直接读字节核对，§8 详表）完全一致地呈现标准布局：

- 槽 0：`active=0x00AC71F3`（启用），`passwordIterations` 非零、32 字节盐非零；
- 槽 1–7：`active=0x0000DEAD`（停用），`passwordIterations=0`、`passwordSalt` 全零；但 `keyMaterialOffset`（136, 264, …, 904 扇区，步长 128）与 `stripes=4000` 仍保留布局值。

映射结果：两个夹具均为 `keyslots = {0: …}`、`digests[0].keyslots = [0]`。

**边界探针**（用 `types.SimpleNamespace` 构造 8 个 keyblock，仅改变 `active`，直接调用 `Metadata.from_luks1_header`；这是对映射函数分支的验证，非仓库测试）：

| 槽位 | 注入的 `active` | 含义 | 是否进入报告 | 报告中的键 |
|---:|---:|---|---|---:|
| 0 | `0x00AC71F3` | 规范启用 | 是 | `0` |
| 1 | `0x0000DEAD` | 规范停用 | 否（跳过） | — |
| 2 | `0x0000CAFE` | 旧版启用 `ENABLED_OLD` | **是** | `2` |
| 3 | `0x00000000` | 旧版停用 `DISABLED_OLD` | **是**（谓词只认 `0xDEAD`） | `3` |
| 4 | `0x12345678` | 未知/损坏字 | **是** | `4` |
| 5 | `0x0000DEAD` | 规范停用 | 否 | — |
| 6 | `0x00AC71F3` | 规范启用 | 是 | `6` |
| 7 | `0x0000DEAD` | 规范停用 | 否 | — |

实测输出：`mapped keyslot indices: [0, 2, 3, 4, 6]`，`digest.keyslots: [0, 2, 3, 4, 6]`。

### 5.4 对取证解读的含义

- 对**由标准 cryptsetup 生成、状态字未被破坏**的 LUKS1 镜像，该映射与"启用槽集合"语义一致：报告中的每个 `Keyslot` 对应一个 `0xAC71F3` 槽，缺失的键对应 `0xDEAD` 槽。两个夹具的端到端解密成功（§8）佐证了这一点。
- 但从**代码证明力**角度，报告的槽集合是"`active` 不等于 `0xDEAD`"这一宽松谓词的产物，而非对 LUKS1 状态机的完整实现：
  - 旧版状态词 `0xCAFE`/`0x0`、或 `active` 字段损坏/被篡改但不等于 `0xDEAD` 的槽，会被当作启用槽写入报告（其参数随后会参与口令尝试；算法/参数异常会在派生或解密阶段报错）；
  - 反之，一个实际仍含密钥材料的启用槽，若其 `active` 被改成恰好 `0xDEAD`，会从报告中消失（磁盘上的 AF 材料仍在 `keyMaterialOffset` 处）。
- **统一报告无法表达"停用槽"**：模型里没有 `state`/`active` 字段，也没有槽总数；`keyslots` 的稀疏键只能暗示哪些下标缺失。停用槽 keyblock 中的残留参数（迭代数、盐、偏移、条纹数）在映射时被读取为 cstruct 对象属性但随即随 `continue` 丢弃，**不出现在 `Metadata`/报告中**。
- 取证若需要完整槽状态（包括被 `luksKillSlot` 杀死的槽及其残留），应绕过统一模型，直接用 `c_luks.luks_phdr` 解析头：槽 `i` 的 `active` 在绝对偏移 `208+48i`（u32be），其余字段按 §3.1 表定位。注意本仓库夹具中停用槽的盐/迭代已被清零，而偏移/条纹保留——真实镜像的残留程度需逐案检验，代码不做任何推测。

---

## 6. 逐字段溯源表（统一 Metadata 全字段）

来源类别图例：

- **【盘】** 磁盘字节经 cstruct 大端解析后原样进入模型（字符串仅做 NUL 裁剪/解码）；
- **【换】** 磁盘值经确定性变换（单位换算、拼接、乘法、编号、派生列表）；
- **【合】** 解析器合成的常量/字面量，LUKS1 磁盘格式中无对应字段；
- **【空】** 统一模型的 schema 占位 `None`（为 LUKS2/其他类型字段预留）；
- **【运】** 不在映射时定值，而在解锁/打开流时按运行环境计算。

### 6.1 `config: Config`（`metadata.py:66-71`；赋值 `metadata.py:174`）

| 报告字段 | LUKS1 取值 | 类别 | 来源 / 代码位置 |
|---|---|---|---|
| `config.json_size` | `0` | 【合】 | 硬编码 `Config(0, None, None, None)`（`metadata.py:174`）。LUKS1 无 JSON 区，`0` 是占位而非实测 JSON 长度；LUKS2 中该值来自 JSON `config.json_size`（`metadata.py:67`、`test_metadata.py:45`） |
| `config.keyslots_size` | `None` | 【空】 | 同上；LUKS1 无此配置项，槽区范围由 8 个固定 keyblock 的偏移隐式确定 |
| `config.flags` | `None` | 【空】 | LUKS1 头无 flags（LUKS2 JSON `config.flags`） |
| `config.requirements` | `None` | 【空】 | LUKS1 无 requirements 机制（LUKS2 JSON） |

### 6.2 `keyslots` 容器与 `Keyslot` 顶层（`metadata.py:111-122`；赋值 `:187-213`）

| 报告字段 | LUKS1 取值（夹具实测） | 类别 | 磁盘来源 / 赋值位置 |
|---|---|---|---|
| `keyslots` 的键 | `0`（夹具）；可为 `0..7` 的稀疏子集 | 【换】 | `enumerate(header.keyblock)` 的下标（`metadata.py:183`），即物理 keyblock 序号 |
| `Keyslot.type` | `"luks1"` | 【合】 | 常量（`metadata.py:188`）。格式标签；LUKS2 JSON 槽为 `"luks2"`。解锁代码不按此字段分支 |
| `Keyslot.key_size` | `16` | 【盘】 | `header.keyBytes`，头偏移 108 u32be（`metadata.py:189`；`c_luks.py:64`）。VMK 字节长度 |
| `Keyslot.area` | `KeyslotArea(...)` | — | 见 §6.3 |
| `Keyslot.priority` | `None` | 【空】 | 硬编码（`metadata.py:200`）；LUKS1 无槽优先级 |
| `Keyslot.kdf` | `KeyslotKdf(...)` | — | 见 §6.4 |
| `Keyslot.af` | `KeyslotAf(...)` | — | 见 §6.5 |
| `Keyslot.mode` | `None` | 【空】 | 硬编码（`metadata.py:211`）；仅 `type=="reencrypt"` 槽使用 |
| `Keyslot.direction` | `None` | 【空】 | 硬编码（`metadata.py:212`）；同上 |

### 6.3 `Keyslot.area: KeyslotArea`（`metadata.py:74-87`；赋值 `:190-199`）

| 报告字段 | LUKS1 取值（夹具槽0） | 类别 | 来源 / 变换 / 位置 |
|---|---|---|---|
| `area.type` | `"raw"` | 【合】 | 常量（`metadata.py:191`）。LUKS1 槽材料是经口令密钥加密 + AF 扩散的原始区域，对应统一模型 raw area |
| `area.offset` | `4096` | 【换】 | `block.keyMaterialOffset * 512`（`metadata.py:192`）。磁盘字段在 keyblock+40 u32be（夹具=8 扇区）；×512 换算为相对卷首的字节偏移 |
| `area.size` | `64000` | 【换】 | `header.keyBytes * block.stripes`（`metadata.py:193`）= 16×4000。这是 **AF 编码密钥材料的精确字节长度**，由两个磁盘字段相乘得到，磁盘上无 size 字段。它**不是**槽位磁盘占用步长：夹具相邻槽 `keyMaterialOffset` 差 128 扇区 = 65536 字节（4096 对齐步长），该步长不被映射/解密使用 |
| `area.encryption` | `"aes-ecb"` | 【换】 | `cipher_spec`：`"-".join([cipherName, cipherMode])`，两者先 `rstrip(b"\x00").decode()`（`metadata.py:180`、`:194`）。磁盘上 `aes`@偏移8 与 `ecb`@偏移40 是两个独立 NUL 填充串，`"aes-ecb"` 是规范化拼接结果。若 `cipherMode` 为 `cbc-essiv:sha256` 等，拼接结果即完整 dm-crypt 规格，可被 `parse_cipher_spec` 解析（`crypto/__init__.py:59-108`） |
| `area.key_size` | `16` | 【盘】 | 同 `header.keyBytes`（`metadata.py:195`），在 area 内重复一份以对齐 LUKS2 raw area schema；建密文时按 `key_size*8` 传位长（`luks.py:164`） |
| `area.hash` | `None` | 【空】 | `metadata.py:196`；仅 LUKS2 `checksum` area 使用 |
| `area.sector_size` | `None` | 【空】 | `metadata.py:197`；同上 |
| `area.shift_size` | `None` | 【空】 | `metadata.py:198`；仅 `datashift`/`datashift-journal` area 使用 |

### 6.4 `Keyslot.kdf: KeyslotKdf`（`metadata.py:90-100`；赋值 `:201-209`）

| 报告字段 | LUKS1 取值（aes-ecb 夹具槽0） | 类别 | 来源 / 位置 |
|---|---|---|---|
| `kdf.type` | `"pbkdf2"` | 【合】 | 常量（`metadata.py:202`）。LUKS1 格式规定口令派生固定为 PBKDF2-HMAC；头中**不存储** KDF 类型 |
| `kdf.salt` | `ce3674be…a3a9feb`（32 字节） | 【盘】 | `block.passwordSalt`，keyblock+8 `char[32]`（`metadata.py:203`；`c_luks.py:51`） |
| `kdf.hash` | `"sha256"`（sha1 夹具为 `"sha1"`） | 【盘→换】 | 全局 `header.hashSpec` 去 NUL 解码（`metadata.py:181`、`:204`）。LUKS1 没有每槽独立哈希字段，所有槽共用头哈希规格 |
| `kdf.iterations` | `3628290`（sha1 夹具 `5777278`） | 【盘】 | `block.passwordIterations`，keyblock+4 u32be（`metadata.py:205`；`c_luks.py:49`） |
| `kdf.time` | `None` | 【空】 | `metadata.py:206`；Argon2 时间成本，LUKS1 不存在 |
| `kdf.memory` | `None` | 【空】 | `metadata.py:207`；Argon2 内存成本 |
| `kdf.cpus` | `None` | 【空】 | `metadata.py:208`；Argon2 并行度 |

### 6.5 `Keyslot.af: KeyslotAf`（`metadata.py:103-108`；赋值 `:210`）

| 报告字段 | LUKS1 取值 | 类别 | 来源 / 位置 |
|---|---|---|---|
| `af.type` | `"luks1"` | 【合】 | 常量（`metadata.py:210`）。标识 LUKS1 反取证分割器；统一模型中 LUKS2 槽若使用 LUKS1 AF 也标 `"luks1"`（见 `tests/luks/test_metadata.py:12`） |
| `af.stripes` | `4000` | 【盘】 | `block.stripes`，keyblock+44 u32be（`metadata.py:210`；`c_luks.py:54`）。标准值等于 `LUKS_STRIPES`（`c_luks.py:28`），但它是逐槽存储字段 |
| `af.hash` | `"sha256"` / `"sha1"` | 【盘→换】 | 复用 `hash_spec`（`metadata.py:210`）。LUKS1 AF 扩散哈希按格式约定与 `hashSpec` 相同，无独立字段；`af.diffuse/merge` 用该名查 `DIGEST_SIZE`（`af.py:7-11, 21-52`） |

### 6.6 `digests[0]: Digest`（`metadata.py:125-134`；赋值 `:215-223`）

| 报告字段 | LUKS1 取值（aes-ecb 夹具） | 类别 | 来源 / 位置 |
|---|---|---|---|
| digest 键 | `0` | 【合】 | 固定写入 `digests[0]`（`metadata.py:215`）。LUKS1 只有一个 MK 摘要，模型 id 由适配层指定 |
| `digest.type` | `"pbkdf2"` | 【合】 | 常量（`metadata.py:216`）；校验侧也只实现 pbkdf2 分支，其他类型 `NotImplementedError`（`luks.py:175-179`） |
| `digest.keyslots` | `[0]`（多启用槽时为全部映射键） | 【换】 | `list(keyslots.keys())`（`metadata.py:217`）。**磁盘上不存在摘要↔槽关联数组**；LUKS1 中所有启用槽包裹同一 MK，唯一摘要隐式覆盖全部槽。该列表是转换时构造的 |
| `digest.segments` | `[0]` | 【合】 | 常量（`metadata.py:218`），链接到唯一合成段 id 0 |
| `digest.salt` | `cdd1891d…70bedf`（32 字节） | 【盘】 | `header.mkDigestSalt`，头偏移 132 `char[32]`（`metadata.py:219`；`c_luks.py:66`） |
| `digest.digest` | `49e70300…0f55a7`（**20 字节**） | 【盘】 | `header.mkDigest`，头偏移 112 `char[20]`（`metadata.py:220`；`c_luks.py:65`）。宽度由结构固定为 20（`LUKS_DIGESTSIZE`），不随 `hashSpec` 输出长度变化；校验时 PBKDF2 输出长度取 `len(digest.digest)=20`（`luks.py:176`），夹具链路验证通过 |
| `digest.hash` | `"sha256"` / `"sha1"` | 【盘→换】 | 复用 `hash_spec`（`metadata.py:221`） |
| `digest.iterations` | `221780`（sha1 夹具 `339125`） | 【盘】 | `header.mkDigestIterations`，头偏移 164 u32be（`metadata.py:222`；`c_luks.py:67`） |

### 6.7 `segments[0]: Segment`（`metadata.py:144-154`；赋值 `:225-234`）

| 报告字段 | LUKS1 取值（两夹具相同） | 类别 | 来源 / 位置 / 运行时语义 |
|---|---|---|---|
| segment 键 | `0` | 【合】 | 固定 `segments[0]`（`metadata.py:225`） |
| `segment.type` | `"crypt"` | 【合】 | 常量（`metadata.py:226`）；LUKS1 载荷即单个 dm-crypt 段 |
| `segment.offset` | `1048576`（1 MiB） | 【换】 | `header.payloadOffset * 512`（`metadata.py:227`）；磁盘 u32@104=2048 扇区（`c_luks.py:63`） |
| `segment.size` | `"dynamic"` | 【合】+【运】 | 硬编码哨兵字符串（`metadata.py:228`）。LUKS1 头不存储载荷大小；`CryptStream` 初始化时若 size 为 `None`/`"dynamic"`，取 `fh.seek(0, SEEK_END) - offset`（`dmcrypt.py:42-43`）。夹具解压流长度 1,050,624 − 1,048,576 = **2048 字节**（4 个 512 扇区，正是测试校验的 4 个已知模式块，`test_luks.py:13-16`） |
| `segment.flags` | `None` | 【空】 | `metadata.py:229`；LUKS1 无段标志 |
| `segment.iv_tweak` | `0` | 【合】 | 常量（`metadata.py:230`）。LUKS1 无段级 IV tweak 字段；解密时扇区 IV = `(段内偏移 // 512) + iv_tweak`（`dmcrypt.py:50`），故基准为段内扇区号；IV 生成方式（plain/essiv 等）由 `cipherMode` 串决定（`crypto/__init__.py:12-19, 94-103`） |
| `segment.encryption` | `"aes-ecb"` | 【换】 | 复用 `cipher_spec`（`metadata.py:231`）。LUKS1 头只有一份密码规格，槽密钥材料加密与数据载荷共用 |
| `segment.sector_size` | `512` | 【合】（格式约定） | 硬编码 512（`metadata.py:232`）。LUKS1 头无扇区大小字段，全部偏移以 512 字节扇区为单位、结构按 512 对齐；该值用于 `AlignedStream` 对齐与密文扇区参数（`luks.py:220`、`dmcrypt.py:34-37`） |
| `segment.integrity` | `None` | 【空】 | `metadata.py:233`；LUKS1 无 dm-integrity |

### 6.8 `tokens`（`metadata.py:157-160`、`:178`、`:236`）

| 报告字段 | LUKS1 取值 | 类别 | 来源 |
|---|---|---|---|
| `tokens` | `{}`（空 dict） | 【合】 | 初始化空字典并原样返回（`metadata.py:178, 236`）。Token 是 LUKS2 JSON 机制，LUKS1 格式不存在 |

### 6.9 不在 `Metadata` 模型内、但同一解析流程中来自磁盘的字段

| 字段 | 取值（夹具） | 类别 | 位置与说明 |
|---|---|---|---|
| `LUKS.uuid` | `2da1eb86-5b4a-4274-a33a-b36a9dd75be2` / `99b82e69-daca-4472-8523-d23f33aae7ab` | 【盘】+【换】 | `UUID(self.header.uuid.strip(b"\x00").decode())`（`luks.py:70`）；磁盘 `uuid[40]`@168。`uuid.UUID` 构造会校验并规范化字符串；**`Metadata` 数据类没有 uuid 字段**（`metadata.py:163-169`），仅序列化 `Metadata` 的报告不会包含 UUID |
| `LUKS.header` | `luks_phdr` 实例 | 【盘】 | 保留完整原始解析头（`luks.py:52, 58`），所有未映射字节（停用槽参数、`active` 原值、padding）均可由此恢复 |
| `LUKS.cipher_name/cipher_mode/hash_spec` | 恒为 `None`（LUKS1 路径） | — | 三个属性在 `luks.py:61-63` 初始化为 `None`，LUKS1 分支未回写（映射用的是 `from_luks1_header` 内局部变量）。取证不应从这三个属性取 LUKS1 算法，应读 `metadata` 或原始头 |
| `LUKS._active_volume_key` | 解锁后为 16 字节 VMK（aes-ecb 夹具口令 `password` → `dd416c18cdcdbdbacc29c14899b0ef2a`） | 密码学恢复产物 | 非元数据字段；由口令经 PBKDF2+AF 解开并经 MK 摘要验证后得到（`luks.py:102-107, 157-181`）。`Metadata` 转换本身不产生它 |

> 序列化说明：统一模型的 JSON 读取约定中，`bytes` 字段按 base64 编解码（`metadata.py:56-57`，示例见 `tests/luks/test_metadata.py:19, 41-42`），LUKS2 JSON 中的整数字段可能以字符串给出并由 `type_(value)` 强转（`metadata.py:60-61`）。但本仓库**只实现了 `from_json`/`from_dict` 读取方向，没有 `to_dict`/`to_json` 序列化器**。因此 LUKS1 映射产出的 dataclass 中盐/摘要为原始 `bytes`；任何报告若按统一 JSON  schema 渲染，通常会将这些字节编码为 base64（也可能由下游选择 hex），该编码是表示层变换、可逆，不改变溯源结论。

---

## 7. 可恢复 / 派生 / 合成 / 不可恢复 分类总账

### 7.1 可从磁盘恢复并进入报告的字段（溯源链完整、代码可逐行证明）

- 算法规格源串：`cipherName@8`、`cipherMode@40`、`hashSpec@72`（经 NUL 裁剪/解码；拼接见 §7.2）。
- 全局参数：`payloadOffset@104`、`keyBytes@108`、`mkDigest@112`（20B）、`mkDigestSalt@132`（32B）、`mkDigestIterations@164`、`uuid@168`（模型外）。
- 每个**非停用**槽 `i`（头偏移 `208+48i`）：`active@+0`（仅作过滤，不入模型）、`passwordIterations@+4`、`passwordSalt@+8`（32B）、`keyMaterialOffset@+40`、`stripes@+44`。

这些字段在报告中的对应关系即 §6 各表的【盘】行；两个夹具的实测值与磁盘字节逐一吻合（§8）。

### 7.2 由磁盘值经确定性变换得到的字段（值的"根"在磁盘）

- `area.offset` / `segment.offset`：扇区数 ×512 → 字节偏移。
- `area.size`：`keyBytes × stripes`（AF 材料长度）。
- `area.encryption` / `segment.encryption`：`cipherName + "-" + cipherMode` 规范化规格串。
- `kdf.hash` / `af.hash` / `digest.hash`：`hashSpec` 规范化（同一磁盘值传播到三处）。
- `keyslots` 键与 `digest.keyslots`：物理数组下标 / 已映射下标集合。
- `LUKS.uuid`（对象层）：UUID 字符串经 `uuid.UUID` 解析校验。
- 报告 JSON 中的 base64/hex 编码（若有）：字节的表示变换。

### 7.3 解析器合成或格式常量（报告里有值，但 LUKS1 磁盘上没有对应字节）

- 类型标签：`Keyslot.type="luks1"`、`Area.type="raw"`、`Kdf.type="pbkdf2"`、`Af.type="luks1"`、`Digest.type="pbkdf2"`、`Segment.type="crypt"`。
- `config = (0, None, None, None)`：`json_size=0` 与三个 `None`。
- 固定 id 与链接：`digests={0}`、`segments={0}`、`digest.segments=[0]`、`tokens={}`。
- 段默认/约定值：`iv_tweak=0`、`sector_size=512`；`size="dynamic"` 哨兵（其运行时数值见 §9 边界）。
- 全部 schema 占位 `None`：`priority`、`kdf.time/memory/cpus`、`area.hash/sector_size/shift_size`、`segment.flags/integrity`、`keyslot.mode/direction`、`config.keyslots_size/flags/requirements`。

> 取证含义：报告中这些字段**不是"从磁盘读到的事实"**，而是适配器为对齐 LUKS2 统一 schema 而填入的语义默认。它们大多与 LUKS1 格式规范一致（如 LUKS1 确实只用 PBKDF2、AF stripes 通常 4000、扇区 512），但"代码填入"这一事实本身必须在报告方法学中注明，不能表述为"头中存储了 KDF 类型/段扇区大小"。

### 7.4 LUKS1 格式中不存在、或转换中被丢弃而无法从 `Metadata` 恢复的信息

- **LUKS2 配置类字段的真实值**：JSON 区大小、keyslots 区大小、flags、requirements——LUKS1 无 JSON 区。
- **Token 及其与槽的绑定**：LUKS1 无 token 机制。
- **每槽优先级、Argon2 参数（time/memory/cpus）**：LUKS1 固定 PBKDF2。
- **多段、段 flags、段完整性（integrity/journal）、存储形式的 `iv_tweak`/`sector_size`**：LUKS1 单 crypt 段且无这些字段。
- **显式的 digest↔keyslot / digest↔segment 绑定表**：LUKS1 单 MK、单摘要、单载荷段，关联是隐含的；报告中的绑定列表由映射派生。
- **LUKS1 头完整性校验值**：格式没有头 checksum（LUKS2 二进制头才有 `csum`，`c_luks.py:116`；且本仓库 LUKS2 解析路径同样不校验该 checksum）。因此代码对 LUKS1 头没有任何完整性验证。
- **停用槽的报告级信息**：`0x0000DEAD` 槽被整体跳过，其 `active`/迭代/盐/偏移/条纹残留不进 `Metadata`；只能直接解析原始 `keyblock` 恢复（§5.4）。
- **槽状态字本身**：`active` 仅用于过滤，不写入统一模型。
- **载荷的逻辑大小/磁盘容量**：LUKS1 头不存储；`"dynamic"` 依赖被解析流的末尾位置（§9.3）。
- **UUID**：磁盘有、解析器也读了，但位于 `LUKS.uuid` 而非统一 `Metadata`。
- **口令与 VMK**：属密码学秘密而非元数据；报告生成（即 `LUKS(...)` + 映射）不需要它们。

---

## 8. 实证记录（本仓库夹具）

### 8.1 原始头解析值

| 项目 | `tests/_data/luks1/aes-ecb.bin.gz` | `tests/_data/luks1/sha1.bin.gz` |
|---|---|---|
| 解压后镜像大小 | 1,050,624 字节（= 1 MiB + 2048） | 同左 |
| magic / version | `LUKS\xba\xbe` / `1` | 同左 |
| cipherName / cipherMode / hashSpec | `aes` / `ecb` / `sha256` | `aes` / `ecb` / `sha1` |
| `payloadOffset` | 2048 扇区 → 1,048,576 字节 | 同左 |
| `keyBytes` | 16（AES-128 级 VMK） | 16 |
| `mkDigestIterations` | 221,780 | 339,125 |
| `mkDigest`（20B） | `49e70300c68089dd867ef0ef0b63ede6340f55a7` | `04aa6a620756002a008c60f03ae1ec26404ae0d1` |
| `mkDigestSalt`（32B） | `cdd1891dec8494f1caf9a0c6f2d3a19451fdf4765d8250393acf89ad7a70bedf` | `97ffd285cd39ea4f8a37d2524198ba2fe12e18744dc4d953850be0fbed251b6c` |
| UUID | `2da1eb86-5b4a-4274-a33a-b36a9dd75be2` | `99b82e69-daca-4472-8523-d23f33aae7ab` |
| 槽 0 `active` | `0x00AC71F3`（启用） | 同左 |
| 槽 0 `passwordIterations` | 3,628,290 | 5,777,278 |
| 槽 0 `passwordSalt` | `ce3674be7c022b2144e80382039b2070fdf87bf9815ed3bf4761cadb0a3a9feb` | `15f42fca83dd2d5a86cbfa0884266d3940f0dfea570c05ff8d0324a91a7da86b` |
| 槽 0 `keyMaterialOffset` / `stripes` | 8 扇区（4096 字节）/ 4000 | 同左 |
| 槽 1–7 `active` | 均 `0x0000DEAD`（停用） | 同左 |
| 槽 1–7 `passwordIterations`/盐 | `0` / 全零 | 同左 |
| 槽 1–7 `keyMaterialOffset` | 136, 264, 392, 520, 648, 776, 904（扇区，步长 128） | 同左 |
| 槽 1–7 `stripes` | 4000 | 同左 |

### 8.2 映射后的统一 Metadata（aes-ecb 夹具，实际运行输出）

```text
Metadata
├── config: Config(json_size=0, keyslots_size=None, flags=None, requirements=None)
├── keyslots: {0: Keyslot(
│       type='luks1', key_size=16, priority=None, mode=None, direction=None,
│       area=KeyslotArea(type='raw', offset=4096, size=64000,
│                         encryption='aes-ecb', key_size=16,
│                         hash=None, sector_size=None, shift_size=None),
│       kdf=KeyslotKdf(type='pbkdf2',
│                       salt=bytes[32] ce3674be…a3a9feb,
│                       hash='sha256', iterations=3628290,
│                       time=None, memory=None, cpus=None),
│       af=KeyslotAf(type='luks1', stripes=4000, hash='sha256'))}
├── digests: {0: Digest(type='pbkdf2', keyslots=[0], segments=[0],
│                       salt=bytes[32] cdd1891d…70bedf,
│                       digest=bytes[20] 49e70300…0f55a7,
│                       hash='sha256', iterations=221780)}
├── segments: {0: Segment(type='crypt', offset=1048576, size='dynamic', flags=None,
│                          iv_tweak=0, encryption='aes-ecb', sector_size=512,
│                          integrity=None)}
└── tokens: {}
LUKS.uuid = 2da1eb86-5b4a-4274-a33a-b36a9dd75be2   # 模型外字段
```

### 8.3 端到端正确性

- `python -m pytest tests/luks/test_luks.py -k luks1 -q` → **2 passed**（`luks1-aes-ecb`、`luks1-aes-ecb-sha1`，口令均为 `password`）。
- 测试断言：解锁后 `find_segment(active_slot).encryption == "aes-ecb"`，并通过 `luks.open()` 读取前 4 个 512 字节扇区，内容分别等于 `bytes([i])*512`（`tests/luks/test_luks.py:13-16, 39-40`）。
- 本分析复现解锁：aes-ecb 夹具口令 `password` → 活动槽 0 → 恢复 VMK `dd416c18cdcdbdbacc29c14899b0ef2a`（16 字节），`unlocked=True`；`find_digest(0)`/`find_segment(0)` 返回值与 §8.2 一致。
- `python -m pytest tests/luks/test_metadata.py -q` → **1 passed**（统一模型 JSON 形状解析基准）。

这组证据证明：映射出的偏移、长度、算法串、KDF/AF/摘要参数在**这两个夹具**上与磁盘真实语义一致，且足以驱动完整解密。

---

## 9. 代码能够证明的边界（取证声明须知）

### 9.1 代码可以直接证明的事项

1. **字段级数据流**：`Metadata.from_luks1_header` 中每个报告字段的赋值表达式可逐行追溯到 `luks_phdr` 的具体结构字段或一个字面量（§6 表与源码行号）；cstruct 偏移/宽度/大端由 `c_luks.py` 定义并经原始字节核对。
2. **版本分派路径**：魔数 + `version` 决定走 LUKS1 结构与适配映射还是 LUKS2 JSON（`luks.py:38-89, 242-262`）。
3. **槽过滤谓词的确切行为**：仅 `active == 0x0000DEAD` 被省略；其他状态值（含旧魔数与未知字）一律映射为启用槽（源码 + §5.3 合成探针）。
4. **变换语义**：扇区×512、`keyBytes*stripes`、密码串拼接、`dynamic` 大小在打开时按流长度计算、PBKDF2 输出长度取 `digest.digest` 宽度等，均有对应消费代码（§4）。
5. **在仓库夹具上的功能正确性**：映射结果可完成口令派生、AF 合并、MK 摘要校验与已知明文解密（§8.3）。

### 9.2 代码不能证明 / 不提供保证的事项

1. **不验证镜像合法性与头完整性**：映射函数不检查魔数/版本/字段范围；`LUKS` 构造仅以"偏移 0 魔数匹配且能读出 version"为入卷条件（`luks.py:250-252, 265-268`）。LUKS1 格式无头校验和，代码也未做任何完整性校验。报告字段可来自畸形/被篡改/刻意构造的头。
2. **不实现完整槽状态机**：谓词是"非 `DEAD` 即映射"的宽松策略，不识别 `0xAC71F3` 启用魔数，也不处理 `0xCAFE`/`0` 旧值的特殊语义。报告的启用槽集合是该策略的产物（§5.4）。
3. **无法从 `Metadata` 证明停用槽的存在与内容**：被跳过槽的原始参数仍在磁盘头中，但统一报告不含；需要直接解析 `luks_phdr.keyblock`。`Metadata` 也不声明 LUKS1 固定 8 槽总数。
4. **不预判算法支持**：映射阶段对任意 `cipherName/cipherMode/hashSpec` 字符串照单全收；支持性在后续 `create_cipher`（仅 AES 且模式限 ecb/cbc/xts、IV 限已知集合，`crypto/__init__.py:39-46`）与 `hashlib`/KDF 调用时才暴露错误。
5. **`size="dynamic"` 不是头证据值**：实际载荷长度 = 被解析文件流的 `SEEK_END − payloadOffset`（`dmcrypt.py:42-43`）。对**完整**磁盘镜像这等于镜像容量减偏移；对**截断/分片/转换过**的证据，它反映证据流长度而非原始卷容量；`fve-dd` 等工具按此流解密输出（`tools/dd.py`）。
6. **报告渲染层不在本仓库**：仓库没有 `Metadata` 序列化器，也没有生成法医报告的代码；`JsonItem` 仅提供 LUKS2 JSON 的**读取**（`from_json`/`from_dict`）与 bytes→base64 的类型约定。最终报告是否包含 `uuid`、盐/摘要用 base64 还是 hex、是否展示停用槽，取决于下游消费方（如 `dissect.target` 或自研报告器）。本分析的结论限定在仓库内统一模型及其直接数据流。
7. **实证覆盖有限**：仓库 LUKS1 夹具仅 2 个，均为单槽启用、`aes-ecb`、`keyBytes=16`、载荷仅 4 扇区已知模式的小型合成镜像；测试未覆盖多槽同时启用、`sha512`、`cbc-*`/`xts-*`、旧状态词、损坏头与真实大容量镜像。§5.3 的多状态探针只验证了映射分支的选择行为，未对这些情形做密码学端到端验证。
8. **比较性结论需外部格式资料支撑**：本文关于"LUKS1 格式规定 PBKDF2/AF/512 扇区/单摘要/无校验和"等陈述，其代码内依据是 `c_luks.py` 的结构与常量注释及映射实现；若报告需引用格式规范原文，应另行核对 cryptsetup 官方 LUKS1 on-disk format 文档（代码 docstring 引用了 cryptsetup 仓库与 LUKS2 格式 PDF，`luks.py:27-29`）。

---

## 10. 给取证报告的字段解读清单（建议随报告附注）

1. 看到 `config.json_size = 0`、`keyslots_size/flags/requirements = null`：这是 **LUKS1→统一模型的适配占位**，不代表 LUKS2 式配置实测值。
2. 所有 `type` 为 `"luks1"`/`"raw"`/`"pbkdf2"`/`"crypt"` 的标签是**解析器填入的格式分类常量**；真正的磁盘算法证据是 `area.encryption` 与各 `hash` 字段（根源为头中 `cipherName/cipherMode/hashSpec`）。
3. 所有 `offset` 类字段报告值已是**字节**；磁盘原始单位是 512 字节扇区（`keyMaterialOffset`、`payloadOffset`），换算由代码完成。
4. `keyslot.area.size = key_size × stripes` 是 **AF 材料长度**（常见 16×4000=64000 或 32×4000=128000），不是密钥槽在磁盘上的分配步长。
5. `digests` 与 `segments` 恒为单 id `0`；`digest.keyslots` 是"本次映射出的槽号"而非磁盘存储的绑定关系；`tokens` 恒空。
6. `segment.size = "dynamic"` 应在报告中注明"长度由证据流末尾推导"，必要时给出运行时计算值与证据文件大小。
7. 报告若只含 `Metadata`：**UUID 不在其中**；UUID 需从 `LUKS.uuid` 或头偏移 168 读取并单独列入报告。
8. 槽位结论应表述为："统一报告列出的密钥槽 = 头中 `active ≠ 0x0000DEAD` 的 keyblock"；若案件需要证明停用/被杀槽，补充直接解析 `luks_phdr.keyblock[0..7]` 的结果（偏移与字段见 §3.1、§5.4），并说明本解析器对非 `DEAD` 状态字的宽松处理。
9. 报告方法学中应写明：LUKS1 头无校验和，本解析器不验证头完整性；字段真实性依赖证据镜像本身的获取与保全链条，而非解析器校验。
10. 元数据报告的生成不依赖口令；盐、迭代数、摘要、偏移等均为明文磁盘元数据，可在未解锁状态下完整提取与溯源。

---

## 附录 A：复现实验（在仓库根目录执行）

```bash
# 1) 运行仓库自带 LUKS1 端到端测试（需要已安装 dissect.cstruct / dissect.util / pycryptodome / pytest；
#    本环境解释器为 python3）
python3 -m pytest tests/luks/test_luks.py -k luks1 -q
python3 -m pytest tests/luks/test_metadata.py -q

# 2) 转储两个 LUKS1 夹具的原始头与映射结果（只读，不修改仓库）
python3 - <<'PY'
import gzip, sys
sys.path.insert(0, ".")
from dissect.fve.luks.c_luks import c_luks
from dissect.fve.luks.luks import LUKS

for name in ["tests/_data/luks1/aes-ecb.bin.gz", "tests/_data/luks1/sha1.bin.gz"]:
    with gzip.open(name, "rb") as fh:
        h = c_luks.luks_phdr(fh)
    print(name, "version=", h.version,
          "cipher=", b"-".join([h.cipherName.rstrip(b"\0"), h.cipherMode.rstrip(b"\0")]).decode(),
          "hash=", h.hashSpec.rstrip(b"\0").decode(),
          "payload_bytes=", h.payloadOffset * 512, "keyBytes=", h.keyBytes)
    for i, kb in enumerate(h.keyblock):
        print(f"  slot[{i}] active=0x{kb.active:08X} iters={kb.passwordIterations} "
              f"kmo_sectors={kb.keyMaterialOffset} stripes={kb.stripes}")

    with gzip.open(name, "rb") as fh:
        luks = LUKS(fh)
    print("  uuid=", luks.uuid, "mapped keyslots=", list(luks.metadata.keyslots),
          "digest keyslots=", luks.metadata.digests[0].keyslots)
PY

# 3) 验证槽状态谓词的边界行为（合成头，不触碰夹具）
python3 - <<'PY'
import sys, types
sys.path.insert(0, ".")
from dissect.fve.luks.metadata import Metadata
from dissect.fve.luks.c_luks import c_luks

def kb(active):
    return types.SimpleNamespace(active=active, passwordIterations=1000,
                                 passwordSalt=b"S"*32, keyMaterialOffset=8, stripes=4000)

states = [c_luks.LUKS_KEY_ENABLED, c_luks.LUKS_KEY_DISABLED, 0xCAFE, 0,
          0x12345678, c_luks.LUKS_KEY_DISABLED, c_luks.LUKS_KEY_ENABLED, c_luks.LUKS_KEY_DISABLED]
hdr = types.SimpleNamespace(cipherName=b"aes", cipherMode=b"ecb", hashSpec=b"sha256",
                           payloadOffset=2048, keyBytes=16, mkDigest=b"D"*20,
                           mkDigestSalt=b"M"*32, mkDigestIterations=100,
                           keyblock=[kb(a) for a in states])
md = Metadata.from_luks1_header(hdr)
print("mapped indices:", list(md.keyslots.keys()))   # [0, 2, 3, 4, 6]
PY
```

实测预期：测试 `2 passed` + `1 passed`；探针输出与 §8.1、§5.3 一致。

## 附录 B：关键源码索引

| 主题 | 位置 |
|---|---|
| 统一模型数据类（Config/Keyslot/Area/Kdf/Af/Digest/Segment/Token/Metadata） | `dissect/fve/luks/metadata.py:66-169` |
| LUKS1 → Metadata 映射（全部字段赋值） | `dissect/fve/luks/metadata.py:172-236` |
| 槽过滤谓词 | `dissect/fve/luks/metadata.py:183-185` |
| 头识别/版本分派 | `dissect/fve/luks/luks.py:32-92`、`242-262` |
| UUID 解析 | `dissect/fve/luks/luks.py:70` |
| 口令遍历与槽提示 | `dissect/fve/luks/luks.py:124-155` |
| 槽材料读取 + AF 合并 | `dissect/fve/luks/luks.py:157-170` |
| MK 摘要 PBKDF2 校验 | `dissect/fve/luks/luks.py:172-181` |
| digest/segment 查找 | `dissect/fve/luks/luks.py:183-201` |
| `CryptStream` 打开与参数传递 | `dissect/fve/luks/luks.py:203-221` |
| 口令 KDF 分派 | `dissect/fve/luks/luks.py:224-239` |
| LUKS1 结构与状态常量/偏移定义 | `dissect/fve/luks/c_luks.py:5-75`、`122-138` |
| AF 扩散/合并 | `dissect/fve/luks/af.py:14-52` |
| `dynamic` 大小与扇区 IV | `dissect/fve/crypto/dmcrypt.py:42-51` |
| 密码规格解析与默认值 | `dissect/fve/crypto/__init__.py:22-108` |
| LUKS1 端到端测试 | `tests/luks/test_luks.py:36-57` |
| 统一 Metadata JSON 形状基准 | `tests/luks/test_metadata.py:6-48` |
