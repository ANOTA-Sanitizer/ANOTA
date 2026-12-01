use anyhow::{bail, ensure, Context, Result};

fn u32_at(data: &[u8], at: usize) -> Result<u32> {
    let bytes = data.get(at..at + 4).context("truncated BTF")?;
    Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
}

fn name_at(strings: &[u8], offset: u32) -> &[u8] {
    let rest = strings.get(offset as usize..).unwrap_or(&[]);
    &rest[..rest.iter().position(|b| *b == 0).unwrap_or(rest.len())]
}

pub fn member_offset(btf: &[u8], name: &str, member: &str) -> Result<u32> {
    ensure!(btf.get(..2) == Some(&[0x9f, 0xeb][..]), "not little-endian BTF");
    let header_len = u32_at(btf, 4)? as usize;
    let (type_off, type_len) = (u32_at(btf, 8)? as usize, u32_at(btf, 12)? as usize);
    let (str_off, str_len) = (u32_at(btf, 16)? as usize, u32_at(btf, 20)? as usize);
    let types = btf
        .get(header_len + type_off..header_len + type_off + type_len)
        .context("BTF type section out of range")?;
    let strings = btf
        .get(header_len + str_off..header_len + str_off + str_len)
        .context("BTF string section out of range")?;
    let mut at = 0;
    while at + 12 <= types.len() {
        let (name_off, info) = (u32_at(types, at)?, u32_at(types, at + 4)?);
        let (kind, vlen, kind_flag) = ((info >> 24) & 0x1f, (info & 0xffff) as usize, info >> 31);
        at += 12;
        let extra = match kind {
            1 | 14 | 17 => 4,
            3 => 12,
            4 | 5 => 12 * vlen,
            6 | 13 => 8 * vlen,
            15 | 19 => 12 * vlen,
            2 | 7..=12 | 16 | 18 => 0,
            other => bail!("unknown BTF kind {other}"),
        };
        if kind == 4 && vlen > 0 && name_at(strings, name_off) == name.as_bytes() {
            for i in 0..vlen {
                let m = at + 12 * i;
                if name_at(strings, u32_at(types, m)?) == member.as_bytes() {
                    let raw = u32_at(types, m + 8)?;
                    let bits = if kind_flag == 1 { raw & 0xff_ffff } else { raw };
                    ensure!(bits % 8 == 0, "{name}.{member} is a bitfield");
                    return Ok(bits / 8);
                }
            }
            bail!("struct {name} has no member {member}");
        }
        at += extra;
    }
    bail!("struct {name} not found in BTF")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(kind_flag: bool) -> Vec<u8> {
        let strings = b"\0u64\0task_struct\0pid\0start_boottime\0";
        let mut types = Vec::new();
        let push = |v: &mut Vec<u8>, x: u32| v.extend_from_slice(&x.to_le_bytes());
        push(&mut types, 1);
        push(&mut types, 1 << 24);
        push(&mut types, 8);
        push(&mut types, 0x40);
        push(&mut types, 5);
        push(&mut types, (4 << 24) | 2 | if kind_flag { 1 << 31 } else { 0 });
        push(&mut types, 72);
        for (name, offset) in [(17u32, 0u32), (21, 512)] {
            push(&mut types, name);
            push(&mut types, 1);
            push(&mut types, offset);
        }
        let mut btf = vec![0x9f, 0xeb, 1, 0];
        for x in [24u32, 0, types.len() as u32, types.len() as u32, strings.len() as u32] {
            push(&mut btf, x);
        }
        btf.extend(types);
        btf.extend_from_slice(strings);
        btf
    }

    #[test]
    fn finds_struct_member_offsets() {
        for flag in [false, true] {
            let btf = sample(flag);
            assert_eq!(member_offset(&btf, "task_struct", "start_boottime").unwrap(), 64);
            assert_eq!(member_offset(&btf, "task_struct", "pid").unwrap(), 0);
            assert!(member_offset(&btf, "task_struct", "missing").is_err());
            assert!(member_offset(&btf, "mm_struct", "pid").is_err());
        }
        assert!(member_offset(b"junk", "a", "b").is_err());
        if let Ok(btf) = std::fs::read("/sys/kernel/btf/vmlinux") {
            let offset = member_offset(&btf, "task_struct", "start_boottime").unwrap();
            assert!(offset > 0 && offset < 16384 && offset % 8 == 0, "{offset}");
            let offset = member_offset(&btf, "task_struct", "fs").unwrap();
            assert!(offset > 0 && offset < 16384 && offset % 8 == 0, "{offset}");
            let offset = member_offset(&btf, "fs_struct", "umask").unwrap();
            assert!(offset < 256, "{offset}");
        }
    }
}
