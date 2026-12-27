/// Every machine has its loopback, and no test may say what else there is. Names and addresses are not shown on a failure.
#[cfg(windows)]
#[test]
fn the_system_lists_its_cards_and_routes() {
    let cards = super::cards().unwrap();
    assert!(cards.iter().any(|card| card.kind == 24 && card.up));
    let (routes, rules) = (super::routes().unwrap(), super::rules().unwrap());
    let local = routes.iter().find(|way| way.first.is_loopback()).unwrap();
    assert!(local.bits >= 8 && local.bits <= 32);
    assert!(cards.iter().any(|card| card.index == local.interface));
    assert!(rules.iter().any(|rule| rule.interface == local.interface));
}

#[cfg(target_os = "macos")]
#[test]
fn the_system_lists_its_cards_and_routes() {
    assert!(!super::cards().unwrap().is_empty());
    assert!(!super::routes().unwrap().is_empty());
}

/// A list of the cards, twice: nothing of the first is left over. Then one that is longer than allowed, and again a whole one.
#[cfg(target_os = "linux")]
#[test]
fn the_kernel_answers_each_question_whole_or_not_at_all() {
    let mut kernel = super::Kernel::open().unwrap();
    let mut request = [0u8; 32];
    request[..4].copy_from_slice(&32u32.to_ne_bytes());
    request[4..6].copy_from_slice(&libc::RTM_GETLINK.to_ne_bytes());
    let flags = (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16;
    request[6..8].copy_from_slice(&flags.to_ne_bytes());
    let first = kernel.ask(&request, 1 << 20).unwrap();
    assert!(first.len() > 32);
    assert!(kernel.ask(&request, 16).is_err());
    let kind = |bytes: &[u8]| u16::from_ne_bytes([bytes[4], bytes[5]]);
    let again = kernel.ask(&request, 1 << 20).unwrap();
    assert_eq!(kind(&again), libc::RTM_NEWLINK);
}

/// To take away a card that nobody has. Whoever may change cards is told that there is none, everybody else that he may
/// not. Run as root, the first half shows that this can tell the two apart; without rights it proves little.
#[cfg(target_os = "linux")]
#[test]
fn the_socket_cannot_change_a_card_whoever_opened_it() {
    use super::Kernel;
    let mut request = [0u8; 32];
    request[..4].copy_from_slice(&32u32.to_ne_bytes());
    request[4..6].copy_from_slice(&libc::RTM_DELLINK.to_ne_bytes());
    let flags = (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16;
    request[6..8].copy_from_slice(&flags.to_ne_bytes());
    request[20..24].copy_from_slice(&i32::MAX.to_ne_bytes());
    let answer = |mut kernel: Kernel| {
        let answer = kernel.ask(&request, 1 << 20).unwrap();
        -i32::from_ne_bytes(answer[16..20].try_into().unwrap())
    };
    let plain = answer(Kernel::open_as_it_is().unwrap());
    assert!([libc::ENODEV, libc::EPERM].contains(&plain));
    if plain == libc::EPERM {
        eprintln!("  without rights: NOT SHOWN HERE");
    }
    assert_eq!(answer(Kernel::open().unwrap()), libc::EPERM);
    // This thread and its later sockets have what they had
    assert_eq!(answer(Kernel::open_as_it_is().unwrap()), plain);
}
