use anyhow::{Context, Result};
use opaque_ke::{
    CipherSuite, ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialFinalization, CredentialRequest, Identifiers,
    RegistrationRequest, ServerLogin, ServerLoginParameters, ServerRegistration, ServerSetup,
    TripleDh,
};
use rand10::rand_core::UnwrapErr;
use rand10::rngs::SysRng;
use sha2_11::Sha512;

pub const SHARED_PASSWORD_IDENTIFIER: &[u8] = b"valley-remote-v3-shared-password";

pub struct ValleyCipherSuite;

impl CipherSuite for ValleyCipherSuite {
    type OprfCs = opaque_ke::Ristretto255;
    type KeyExchange = TripleDh<opaque_ke::Ristretto255, Sha512>;
    type Ksf = opaque_ke::argon2::Argon2<'static>;
}

pub type Cs = ValleyCipherSuite;

fn identifiers(client: &[u8]) -> Identifiers<'_> {
    Identifiers {
        client: Some(client),
        server: Some(crate::v3::SERVER_IDENTIFIER),
    }
}

pub fn new_server_setup() -> Vec<u8> {
    let mut rng = UnwrapErr(SysRng);
    ServerSetup::<Cs>::new(&mut rng).serialize().to_vec()
}

pub fn deserialize_server_setup(bytes: &[u8]) -> Result<ServerSetup<Cs>> {
    ServerSetup::<Cs>::deserialize(bytes).context("deserialize OPAQUE server setup")
}

pub fn register_password(
    setup: &ServerSetup<Cs>,
    identifier: &[u8],
    password: &str,
) -> Result<Vec<u8>> {
    let mut rng = UnwrapErr(SysRng);
    let client_start = ClientRegistration::<Cs>::start(&mut rng, password.as_bytes())
        .context("start OPAQUE registration")?;
    let server_start = ServerRegistration::<Cs>::start(setup, client_start.message, identifier)
        .context("server OPAQUE registration")?;
    let ksf = opaque_ke::argon2::Argon2::default();
    let client_finish = client_start
        .state
        .finish(
            &mut rng,
            password.as_bytes(),
            server_start.message,
            ClientRegistrationFinishParameters::new(identifiers(identifier), Some(&ksf)),
        )
        .context("finish OPAQUE registration")?;
    Ok(ServerRegistration::<Cs>::finish(client_finish.message)
        .serialize()
        .to_vec())
}

pub struct ClientLoginStart {
    pub state: ClientLogin<Cs>,
    pub message: Vec<u8>,
}

pub fn client_login_start(password: &str) -> Result<ClientLoginStart> {
    let mut rng = UnwrapErr(SysRng);
    let start =
        ClientLogin::<Cs>::start(&mut rng, password.as_bytes()).context("start OPAQUE login")?;
    Ok(ClientLoginStart {
        state: start.state,
        message: start.message.serialize().to_vec(),
    })
}

pub struct ClientLoginFinish {
    pub message: Vec<u8>,
    pub session_key: Vec<u8>,
}

pub fn client_login_finish(
    state: ClientLogin<Cs>,
    password: &str,
    server_message: &[u8],
    identifier: &[u8],
) -> Result<ClientLoginFinish> {
    let mut rng = UnwrapErr(SysRng);
    let response = opaque_ke::CredentialResponse::<Cs>::deserialize(server_message)
        .context("deserialize OPAQUE credential response")?;
    let ksf = opaque_ke::argon2::Argon2::default();
    let finish = state
        .finish(
            &mut rng,
            password.as_bytes(),
            response,
            ClientLoginFinishParameters::new(
                Some(b"valley-remote-v3"),
                identifiers(identifier),
                Some(&ksf),
            ),
        )
        .context("finish OPAQUE login")?;
    Ok(ClientLoginFinish {
        message: finish.message.serialize().to_vec(),
        session_key: finish.session_key.to_vec(),
    })
}

pub struct ServerLoginStart {
    pub state: ServerLogin<Cs>,
    pub message: Vec<u8>,
}

pub fn server_login_start(
    setup: &ServerSetup<Cs>,
    registration: Option<&[u8]>,
    request_message: &[u8],
    identifier: &[u8],
) -> Result<ServerLoginStart> {
    let mut rng = UnwrapErr(SysRng);
    let request = CredentialRequest::<Cs>::deserialize(request_message)
        .context("deserialize OPAQUE credential request")?;
    let registration = match registration {
        Some(bytes) => Some(
            ServerRegistration::<Cs>::deserialize(bytes)
                .context("deserialize OPAQUE registration")?,
        ),
        None => None,
    };
    let start = ServerLogin::start(
        &mut rng,
        setup,
        registration,
        request,
        identifier,
        ServerLoginParameters {
            context: Some(b"valley-remote-v3"),
            identifiers: identifiers(identifier),
        },
    )
    .context("start server OPAQUE login")?;
    Ok(ServerLoginStart {
        state: start.state,
        message: start.message.serialize().to_vec(),
    })
}

pub fn server_login_finish(
    state: ServerLogin<Cs>,
    finalization: &[u8],
    identifier: &[u8],
) -> Result<Vec<u8>> {
    let finalization = CredentialFinalization::<Cs>::deserialize(finalization)
        .context("deserialize OPAQUE finalization")?;
    let finish = state
        .finish(
            finalization,
            ServerLoginParameters {
                context: Some(b"valley-remote-v3"),
                identifiers: identifiers(identifier),
            },
        )
        .context("finish server OPAQUE login")?;
    Ok(finish.session_key.to_vec())
}

pub fn deserialize_registration(bytes: &[u8]) -> Result<ServerRegistration<Cs>> {
    ServerRegistration::<Cs>::deserialize(bytes).context("deserialize OPAQUE registration")
}

pub fn registration_request_is_valid(bytes: &[u8]) -> bool {
    RegistrationRequest::<Cs>::deserialize(bytes).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_and_login_roundtrip() {
        let setup_bytes = new_server_setup();
        let setup = deserialize_server_setup(&setup_bytes).unwrap();
        let identifier = b"ABCD";
        let registration = register_password(&setup, identifier, "correct horse").unwrap();
        let client_start = client_login_start("correct horse").unwrap();
        let server_start = server_login_start(
            &setup,
            Some(&registration),
            &client_start.message,
            identifier,
        )
        .unwrap();
        let client_finish = client_login_finish(
            client_start.state,
            "correct horse",
            &server_start.message,
            identifier,
        )
        .unwrap();
        let server_key =
            server_login_finish(server_start.state, &client_finish.message, identifier).unwrap();
        assert_eq!(client_finish.session_key, server_key);
    }

    #[test]
    fn wrong_password_fails() {
        let setup = deserialize_server_setup(&new_server_setup()).unwrap();
        let identifier = b"ABCD";
        let registration = register_password(&setup, identifier, "right").unwrap();
        let client_start = client_login_start("wrong").unwrap();
        let server_start = server_login_start(
            &setup,
            Some(&registration),
            &client_start.message,
            identifier,
        )
        .unwrap();
        assert!(client_login_finish(
            client_start.state,
            "wrong",
            &server_start.message,
            identifier
        )
        .is_err());
    }
}
