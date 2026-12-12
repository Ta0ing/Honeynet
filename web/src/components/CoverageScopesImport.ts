// The inventory API owns subnet and host validation. Reject non-IP columns
// locally so unrelated content in a selected file never reaches that API.
function addressKey(value: string): string | undefined {
  if (value.includes(':') && /^[0-9a-f:.]+$/i.test(value)) {
    try {
      // The URL parser normalizes compressed IPv6 without a network request.
      return new URL(`http://[${value}]/`).hostname.slice(1, -1);
    } catch { return; }
  }
  const octets = value.split('.');
  if (octets.length === 4 && octets.every(n => /^(0|[1-9]\d{0,2})$/.test(n) && +n < 256)) return value;
}

export async function importAddresses(file: File, hosts: string) {
  if (file.size > 16 * 1024) throw new Error('文件请控制在 16 KiB 以内');
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(await file.arrayBuffer());
  } catch {
    throw new Error('文件读取失败，请选择 UTF-8 编码的 CSV 或 TXT 文件');
  }
  const addresses = new Map<string, string>();
  for (const value of hosts.split(/[\s,，]+/).filter(Boolean)) {
    const key = addressKey(value);
    if (!key) throw new Error('请先检查草稿中的 IP 地址');
    addresses.set(key, value);
  }
  const before = addresses.size;
  let first = true, rows = 0;
  for (const [i, raw] of text.split(/\r\n?|\n/).entries()) {
    const value = raw.trim().replace(/^"([^"]*)"$/, '$1').trim();
    if (!raw.trim()) continue;
    const header = first && /^(ip|ip ?地址|address)$/i.test(value);
    first = false;
    if (header) continue;
    const key = addressKey(value);
    if (!key) throw new Error(`第 ${i + 1} 行有误，文件应只有一列 IP 地址`);
    if (!addresses.has(key)) addresses.set(key, value);
    rows++;
    if (addresses.size > 256) throw new Error('合并后超过 256 个 IP，请拆分清单');
  }
  if (!rows) throw new Error('文件中没有 IP 地址');
  const added = addresses.size - before;
  return {
    hosts: [...addresses.values()].join('\n'),
    notice: `已追加 ${added} 个 IP，跳过 ${rows - added} 个重复项。草稿共 ${addresses.size} 个 IP。`,
  };
}
