import { useState } from 'react';
import { Button, Message, Popconfirm, Tooltip } from '@arco-design/web-react';
import { IconDownload } from '@arco-design/web-react/icon';
import { api, blobErrorMessage } from '../api';
import { isValidSHA256, triggerBlobDownload } from '../evolution';
import { useAuth } from '../store';

export default function ArtifactDownloadButton({
  sha256,
  name,
  kind,
  size = 'mini',
  type = 'text',
  label = '下载加密隔离包',
}: {
  sha256?: string;
  name?: string;
  kind?: string;
  size?: 'mini' | 'small' | 'default' | 'large';
  type?: 'text' | 'secondary' | 'primary' | 'outline' | 'dashed';
  label?: string;
}) {
  const role = useAuth((state) => state.user?.role);
  const [downloading, setDownloading] = useState(false);

  if (!isValidSHA256(sha256)) return null;
  if (role !== 'admin') {
    return (
      <Tooltip content="需管理员权限方可下载加密隔离样本包">
        <span style={{ display: 'inline-block' }}>
          <Button size={size} type={type} icon={<IconDownload />} disabled>
            {label}
          </Button>
        </span>
      </Tooltip>
    );
  }
  const cleanSHA = String(sha256).trim().toLowerCase();

  const onConfirmDownload = async () => {
    if (downloading) return;
    setDownloading(true);
    try {
      const blob = await api.get<unknown, Blob>(`/artifacts/${encodeURIComponent(cleanSHA)}/download`, {
        params: { format: 'zip_infected', confirm_inert: 1 },
        responseType: 'blob',
      });
      const prefix = kind === 'pcap' || kind === 'pcap_slice' ? 'honeynet-pcap' : 'honeynet-sample';
      const safeName = String(name || '')
        .trim()
        .replace(/[^a-zA-Z0-9._-]+/g, '-')
        .replace(/^-+|-+$/g, '')
        .slice(0, 32);
      const filename = `${prefix}-${safeName ? `${safeName}-` : ''}${cleanSHA.slice(0, 12)}.zip`;
      triggerBlobDownload(blob instanceof Blob ? blob : new Blob([String(blob ?? '')]), filename);
      Message.success('已导出加密隔离样本包（解压密码 infected），本次下载已记入审计日志');
    } catch (error) {
      Message.error(await blobErrorMessage(error));
    } finally {
      setDownloading(false);
    }
  };

  return (
    <Popconfirm
      title={
        <div style={{ maxWidth: 280 }}>
          <strong>确认下载加密隔离样本包？</strong>
          <div style={{ fontSize: 12, marginTop: 4, lineHeight: 1.5 }}>
            服务端将解密并打包为密码 <code>infected</code> 的加密 ZIP 归档，本次下载会写入操作审计日志。
          </div>
        </div>
      }
      okText="确认下载"
      okButtonProps={{ status: 'warning' }}
      onOk={onConfirmDownload}
    >
      <Button size={size} type={type} icon={<IconDownload />} loading={downloading}>
        {label}
      </Button>
    </Popconfirm>
  );
}