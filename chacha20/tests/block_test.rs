use tfhe::boolean::prelude::*;
use chacha20::chacha_block_homomorphic;

mod common;
use common::{generate_and_encrypt_32bits, qr_plain, add_plain};

#[test]
fn test_chacha_block() {

    // generating keys
    let (client_key, server_key) = gen_keys();

    let mut total_time = std::time::Duration::new(0, 0);

    for _ in 0..10{
        // constant bits of ChaCha20
        let constant = vec![
            // 0x61707865 = 0110 0001 0111 0000 0111 1000 0110 0101, 
            false, true, true, false, false, false, false, true,
            false, true, true, true, false, false, false, false,
            false, true, true, true, true, false, false, false,
            false, true, true, false, false, true, false, true,

            // 0x3320646e = 0011 0011 0010 0000 0110 0100 0110 1110
            false, false, true, true, false, false, true, true, 
            false, false, true, false, false, false, false, false,
            false, true, true, false, false, true, false, false,
            false, true, true, false, true, true, true, false, 

            // 0x79622d32 = 0111 1001 0110 0010 0010 1101 0011 0010
            false, true, true, true, true, false, false, true,
            false, true, true, false, false, false, true, false,
            false, false, true, false, true, true, false, true,
            false, false, true, true, false, false, true, false,

            // 0x6b206574 = 0110 1011 0010 0000 0110 0101 0111 0100
            false, true, true, false, true, false, true, true, 
            false, false, true, false, false, false, false, false, 
            false, true, true, false, false, true, false, true,
            false, true, true, true, false, true, false, false,

        ];

        // generating random key, nonce and counter
        let mut key_plain = Vec::with_capacity(256);
        let mut key_enc = Vec::with_capacity(256);
        let mut nonce_plain = Vec::with_capacity(64);
        let mut nonce_enc = Vec::with_capacity(64);
        let mut counter_plain = Vec::with_capacity(64);
        let mut counter_enc = Vec::with_capacity(64);

        for _ in 0..8 {
            let (_integer_key, vec_plain_key, vec_ct_key) = generate_and_encrypt_32bits(&client_key);
            key_plain.extend(vec_plain_key);
            key_enc.extend(vec_ct_key);
        }

        for _ in 0..2 {
            let (_integer_nonce, vec_plain_nonce, vec_ct_nonce) = generate_and_encrypt_32bits(&client_key);
            nonce_plain.extend(vec_plain_nonce);
            nonce_enc.extend(vec_ct_nonce);
        }

        for _ in 0..2 {
            let (_integer_counter, vec_plain_counter, vec_ct_counter) = generate_and_encrypt_32bits(&client_key);
            counter_plain.extend(vec_plain_counter);
            counter_enc.extend(vec_ct_counter);
        }

        // initializing the initial state with constant, key, counter and nonce bits
        let mut initial_state_plain = Vec::with_capacity(512);
        for &bit in constant.iter() {
            initial_state_plain.push(bit);
        }
        initial_state_plain.extend_from_slice(&key_plain);
        initial_state_plain.extend_from_slice(&counter_plain);
        initial_state_plain.extend_from_slice(&nonce_plain);

        // encrypting the initial state
        let mut initial_state_ct = Vec::with_capacity(512);
        for i in 0..512 {
            initial_state_ct.push(client_key.encrypt(initial_state_plain[i]));
        }

        // executing the ChaCha20 block homomorphically
        let start_individual = std::time::Instant::now();
        let keystream = chacha_block_homomorphic(initial_state_ct, &server_key, &client_key);
        total_time += start_individual.elapsed();

        // decrypting the keystream
        let mut decrypted_keystream = Vec::with_capacity(512);
        for i in 0..512 {
            decrypted_keystream.push(client_key.decrypt(&keystream[i]));
        }

        // computing the expected keystream with plain ChaCha20
        let mut expected_keystream = Vec::new();
        let mut initial_state = Vec::new();
        let mut state = Vec::new();

        // inserting constant, key, counter and nonce bits into the initial state
        for &bit in constant.iter() {
            initial_state.push(bit);
        }
        initial_state.extend_from_slice(&key_plain);
        initial_state.extend_from_slice(&counter_plain);
        initial_state.extend_from_slice(&nonce_plain);

        // inserting constant, key, counter and nonce bits into the state
        for &bit in constant.iter() {
            state.push(bit);
        }
        state.extend_from_slice(&key_plain);
        state.extend_from_slice(&counter_plain);
        state.extend_from_slice(&nonce_plain);

        // executing 20 Chacha20 rounds
        for _ in (0..20).step_by(2) {
            // odd rounds
        
            // QR(0, 4, 8, 12)
            let mut a = state[0..32].to_vec();
            let mut b = state[128..160].to_vec();
            let mut c = state[256..288].to_vec();
            let mut d = state[384..416].to_vec();
            
            qr_plain(&mut a, &mut b, &mut c, &mut d);
            
            // copying data back
            state[0..32].clone_from_slice(&a);
            state[128..160].clone_from_slice(&b);
            state[256..288].clone_from_slice(&c);
            state[384..416].clone_from_slice(&d);
            
            // QR(1, 5, 9, 13)
            let mut a = state[32..64].to_vec();
            let mut b = state[160..192].to_vec();
            let mut c = state[288..320].to_vec();
            let mut d = state[416..448].to_vec();
            
            qr_plain(&mut a, &mut b, &mut c, &mut d);
        
            state[32..64].clone_from_slice(&a);
            state[160..192].clone_from_slice(&b);
            state[288..320].clone_from_slice(&c);
            state[416..448].clone_from_slice(&d);
        
            // QR(2, 6, 10, 14)
            let mut a = state[64..96].to_vec();
            let mut b = state[192..224].to_vec();
            let mut c = state[320..352].to_vec();
            let mut d = state[448..480].to_vec();
            
            qr_plain(&mut a, &mut b, &mut c, &mut d);
        
            state[64..96].clone_from_slice(&a);
            state[192..224].clone_from_slice(&b);
            state[320..352].clone_from_slice(&c);
            state[448..480].clone_from_slice(&d);

        
            // QR(3, 7, 11, 15)
            let mut a = state[96..128].to_vec();
            let mut b = state[224..256].to_vec();
            let mut c = state[352..384].to_vec();
            let mut d = state[480..512].to_vec();
            
            qr_plain(&mut a, &mut b, &mut c, &mut d);
        
            state[96..128].clone_from_slice(&a);
            state[224..256].clone_from_slice(&b);
            state[352..384].clone_from_slice(&c);
            state[480..512].clone_from_slice(&d);
        
            // even rounds
            // QR(0, 5, 10, 15)
            let mut a = state[0..32].to_vec();
            let mut b = state[160..192].to_vec();
            let mut c = state[320..352].to_vec();
            let mut d = state[480..512].to_vec();
            
            qr_plain(&mut a, &mut b, &mut c, &mut d);
            
            state[0..32].clone_from_slice(&a);
            state[160..192].clone_from_slice(&b);
            state[320..352].clone_from_slice(&c);
            state[480..512].clone_from_slice(&d); 
        
            // QR(1, 6, 11, 12)
            let mut a = state[32..64].to_vec();
            let mut b = state[192..224].to_vec();
            let mut c = state[352..384].to_vec();
            let mut d = state[384..416].to_vec();
            
            qr_plain(&mut a, &mut b, &mut c, &mut d);
        
            state[32..64].clone_from_slice(&a);
            state[192..224].clone_from_slice(&b);
            state[352..384].clone_from_slice(&c);
            state[384..416].clone_from_slice(&d); 
        
            // QR(2, 7, 8, 13)
            let mut a = state[64..96].to_vec();
            let mut b = state[224..256].to_vec();
            let mut c = state[256..288].to_vec();
            let mut d = state[416..448].to_vec();
            
            qr_plain(&mut a, &mut b, &mut c, &mut d);
        
            state[64..96].clone_from_slice(&a);
            state[224..256].clone_from_slice(&b);
            state[256..288].clone_from_slice(&c);
            state[416..448].clone_from_slice(&d);
        
            // QR(3, 4, 9, 14)
            let mut a = state[96..128].to_vec();
            let mut b = state[128..160].to_vec();
            let mut c = state[288..320].to_vec();
            let mut d = state[448..480].to_vec();
            
            qr_plain(&mut a, &mut b, &mut c, &mut d);
        
            state[96..128].clone_from_slice(&a);
            state[128..160].clone_from_slice(&b);
            state[288..320].clone_from_slice(&c);
            state[448..480].clone_from_slice(&d);
        }

        // adding the state to the initial value bits
        for i in 0..16 {
            let start_idx = i * 32;
            let end_idx = start_idx + 32;

            let sum_plain = add_plain(
                &initial_state[start_idx..end_idx].to_vec(), 
                &state[start_idx..end_idx].to_vec()
            );

            expected_keystream.extend(sum_plain);
        }

        // verifying the keystream
        for i in 0..512 {
            assert_eq!(decrypted_keystream[i], expected_keystream[i]);
        }
    }

    println!("Mean time chacha block homomorphic: {:?}", total_time / 10);
}   