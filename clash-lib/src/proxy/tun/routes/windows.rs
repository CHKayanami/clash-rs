use crate::{app::net::OutboundInterface, common::errors::new_io_error};
use anyhow::anyhow;
use ipnet::IpNet;
use std::{io, net::{Ipv4Addr, SocketAddr}};
use tracing::{error, warn};

use windows::{
    Win32::{
        NetworkManagement::IpHelper::{
            CreateIpForwardEntry2, DeleteIpForwardEntry2, DNS_INTERFACE_SETTINGS,
            DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_NAMESERVER, GetIfEntry2,
            IP_ADDRESS_PREFIX, InitializeIpForwardEntry, MIB_IF_ROW2,
            MIB_IPFORWARD_ROW2, SetInterfaceDnsSettings,
        },
        Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_INET},
    },
    core::{GUID, PWSTR},
};

fn route_row(via: &OutboundInterface, dest: &IpNet) -> io::Result<MIB_IPFORWARD_ROW2> {
    let mut row = MIB_IPFORWARD_ROW2::default();
    unsafe {
        InitializeIpForwardEntry(&mut row);
    }

    row.InterfaceIndex = via.index;
    row.DestinationPrefix = IP_ADDRESS_PREFIX {
        Prefix: match dest {
            IpNet::V4(ipv4) => {
                let mut s = SOCKADDR_INET::default();
                s.Ipv4.sin_family = AF_INET;
                s.Ipv4.sin_addr = ipv4.addr().into();
                s
            }
            IpNet::V6(ipv6) => {
                let mut s = SOCKADDR_INET::default();
                s.Ipv6.sin6_family = AF_INET6;
                s.Ipv6.sin6_addr = ipv6.addr().into();
                s
            }
        },
        PrefixLength: dest.prefix_len(),
    };
    // May be too harsh to set zero
    let metric = 0;
    let next_hop: SocketAddr = if dest.addr().is_ipv4() {
        (
            via.addr_v4
                .ok_or(std::io::Error::other("tun interface has no ipv4 address"))?,
            0,
        )
            .into()
    } else {
        (
            via.addr_v6
                .ok_or(std::io::Error::other("tun interface has no ipv6 address"))?,
            0,
        )
            .into()
    };
    row.NextHop = next_hop.into();
    row.Metric = metric;

    Ok(row)
}

pub(super) fn add_route(via: &OutboundInterface, dest: &IpNet) -> io::Result<bool> {
    warn!("adding route to destination {} via {}", dest, via.name);
    let row = route_row(via, dest)?;
    let res = unsafe { CreateIpForwardEntry2(&row) };
    if res.is_err() {
        let err = res.to_hresult();
        let code = err.0 as u32;
        let win32_code = res.0;
        // 5010 / 0x80071392: ERROR_OBJECT_ALREADY_EXISTS, 80 / 0x80070050: ERROR_FILE_EXISTS
        if code == 0x80071392 || code == 0x80070050 || win32_code == 5010 || win32_code == 80 {
            warn!(
                "route to destination {} via {} already exists, keeping existing route",
                dest, via.name
            );
            return Ok(false);
        }

        error!(
            "failed to add route to destination {} via {}: {}",
            dest, via.name, err.message()
        );
        return Err(new_io_error(err.message()));
    }

    Ok(true)
}

fn get_guid(iface: &OutboundInterface) -> Option<GUID> {
    let mut if_row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
    if_row.InterfaceIndex = iface.index;

    let result = unsafe { GetIfEntry2(&mut if_row) }.to_hresult().ok();

    match result {
        Ok(_) => Some(if_row.InterfaceGuid),
        Err(e) => {
            error!(
                "failed to get interface row with index: {} due to {}",
                iface.index, e
            );
            None
        }
    }
}
// SetInterfaceDnsSettings()
// See https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-setinterfacednssettings
pub fn set_dns_v4(
    iface: &OutboundInterface,
    name_servers: &[Ipv4Addr],
) -> anyhow::Result<()> {
    let mut dns_wstr = name_servers
        .iter()
        .map(|x| x.to_string())
        .collect::<Vec<String>>()
        .join(",")
        .encode_utf16()
        .collect::<Vec<u16>>();
    dns_wstr.push(0); // ensure ending with null

    let dns_settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: DNS_SETTING_NAMESERVER as u64,
        NameServer: PWSTR::from_raw(dns_wstr.as_mut_ptr()),
        ..Default::default()
    };

    let guid =
        get_guid(iface).ok_or(anyhow!("interface {} not found", iface.name))?;

    unsafe { SetInterfaceDnsSettings(guid, &dns_settings) }
        .to_hresult()
        .ok()
        .map_err(|e| anyhow::anyhow!(e))
}

pub(super) fn delete_route(via: &OutboundInterface, dest: &IpNet) -> io::Result<()> {
    warn!("deleting route to destination {} via {}", dest, via.name);
    let row = route_row(via, dest)?;
    let res = unsafe { DeleteIpForwardEntry2(&row) };
    if res.is_err() {
        let err = res.to_hresult();
        let code = err.0 as u32;
        let win32_code = res.0;
        // 1168 / 0x80070490: ERROR_NOT_FOUND, route already removed or not found
        if code != 0x80070490 && win32_code != 1168 {
            warn!(
                "failed to delete route to destination {} via {}: {}",
                dest, via.name, err.message()
            );
            return Err(new_io_error(err.message()));
        }
    }

    Ok(())
}
