import { useEffect, useState } from 'react';
import QRCode from 'qrcode';

export function QrCodeBox({
  value,
  size = 156,
  label = '微信 / 代理客户端扫码导入',
}: {
  value: string;
  size?: number;
  label?: string;
}) {
  const [dataUrl, setDataUrl] = useState<string>('');
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let active = true;
    if (!value) {
      setDataUrl('');
      setFailed(false);
      return;
    }
    QRCode.toDataURL(value, {
      width: size * 2,
      margin: 2,
      errorCorrectionLevel: 'M',
      color: {
        dark: '#0f172a',
        light: '#ffffff',
      },
    })
      .then((url) => {
        if (!active) return;
        setDataUrl(url);
        setFailed(false);
      })
      .catch(() => {
        if (!active) return;
        setFailed(true);
      });
    return () => {
      active = false;
    };
  }, [value, size]);

  if (!value) return null;
  if (failed) {
    return (
      <div className="flex items-center justify-center rounded-xl border border-slate-200 bg-white px-4 py-3 text-xs text-slate-600 dark:border-slate-700">
        二维码生成失败，请直接复制链接
      </div>
    );
  }

  return (
    <div className="flex flex-col items-center gap-1.5 rounded-xl border border-slate-200 bg-white p-2.5 text-center shadow-sm dark:border-slate-700 dark:bg-white">
      {dataUrl ? (
        <img
          src={dataUrl}
          alt={label}
          width={size}
          height={size}
          className="block rounded"
          style={{ width: size, height: size }}
        />
      ) : (
        <div
          className="animate-pulse rounded bg-slate-100"
          style={{ width: size, height: size }}
        />
      )}
      <span className="text-[11px] font-medium !text-slate-600">{label}</span>
    </div>
  );
}
