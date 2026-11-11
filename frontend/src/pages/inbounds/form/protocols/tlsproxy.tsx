import { Input, Switch } from 'antd';
import { useTranslation } from 'react-i18next';
import { FormField, rhfZodValidate } from '@/components/form/rhf';
import { TLSProxyRequiredTextSchema } from '@/schemas/protocols/inbound/tlsproxy';

export default function TLSProxyFields({ protocol }: { protocol: string }) {
  const { t } = useTranslation();
  return (
    <>
      <FormField name="settings.server_name" label={t('pages.inbounds.tlsProxy.serverName')}>
        <Input placeholder="vpn.example.com" />
      </FormField>
      {protocol === 'shadowtls' ? (
        <>
          <FormField
            name="settings.handshake_server"
            label={t('pages.inbounds.tlsProxy.handshake')}
            rules={{ validate: rhfZodValidate(TLSProxyRequiredTextSchema) }}
          >
            <Input placeholder="www.example.com:443" />
          </FormField>
          <FormField
            name="settings.shadowsocks_password"
            label={t('pages.inbounds.tlsProxy.innerPassword')}
            rules={{ validate: rhfZodValidate(TLSProxyRequiredTextSchema) }}
          >
            <Input.Password autoComplete="new-password" />
          </FormField>
        </>
      ) : (
        <>
          <FormField
            name="settings.certificate"
            label={t('pages.inbounds.tlsProxy.certificate')}
            rules={{ validate: rhfZodValidate(TLSProxyRequiredTextSchema) }}
          >
            <Input.TextArea rows={3} />
          </FormField>
          <FormField
            name="settings.private_key"
            label={t('pages.inbounds.tlsProxy.privateKey')}
            rules={{ validate: rhfZodValidate(TLSProxyRequiredTextSchema) }}
          >
            <Input.TextArea rows={3} />
          </FormField>
        </>
      )}
      {(protocol === 'trusttunnel' || protocol === 'naive') && (
        <FormField name="settings.http3" label="HTTP/3" valueProp="checked">
          <Switch />
        </FormField>
      )}
    </>
  );
}
