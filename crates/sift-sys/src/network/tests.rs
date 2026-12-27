/// Every machine has its loopback, and no test may say what else there is. Names and addresses are not shown on a failure.
#[cfg(windows)]
#[test]
fn the_system_lists_its_cards_and_routes() {
    let cards = super::cards().unwrap();
    assert!(cards.iter().any(|card| card.kind == 24 && card.up));
    let (routes, costs) = (super::routes().unwrap(), super::costs().unwrap());
    let local = routes.iter().find(|way| way.first.is_loopback()).unwrap();
    assert!(local.bits >= 8 && local.bits <= 32);
    assert!(cards.iter().any(|card| card.index == local.interface));
    assert!(costs.iter().any(|cost| cost.0 == local.interface));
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
