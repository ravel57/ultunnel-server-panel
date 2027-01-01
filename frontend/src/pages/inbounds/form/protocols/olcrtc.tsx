import { Input, Select, Switch } from 'antd';
import { z } from 'zod';
import { FormField, rhfZodValidate } from '@/components/form/rhf';

export default function OLCRTCFields() {
  return (
    <>
      <FormField
        name="settings.room"
        label="olcRTC Room ID / URL"
        rules={{ validate: rhfZodValidate(z.string().trim().min(1)) }}
      >
        <Input placeholder="https://meet.example.org/room" />
      </FormField>
      <FormField name="settings.provider" label="WebRTC provider">
        <Input placeholder="jitsi" />
      </FormField>
      <FormField name="settings.provider_token" label="Provider token">
        <Input.Password autoComplete="new-password" />
      </FormField>
      <FormField name="settings.transport" label="WebRTC transport">
        <Select
          options={['datachannel', 'vp8channel', 'seichannel'].map((value) => ({
            value,
            label: value,
          }))}
        />
      </FormField>
      <FormField name="settings.udp" label="UDP" valueProp="checked">
        <Switch />
      </FormField>
    </>
  );
}
