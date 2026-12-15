use laravel::{
    config::{Config, Env},
    container::{Container, Registrar},
    foundation::ServiceProvider,
};

use crate::{UriConfig, UriService};

/// Registers a shared [`UriService`] with the configuration for League URI operations.
///
/// Laravel resolves the service during boot, so invalid settings fail startup.
///
/// ```
/// use laravel::Application;
/// use laravel_rust_uri::UriServiceProvider;
///
/// let _builder = Application::configure().with_providers(|providers| {
///     providers.add(UriServiceProvider::new());
/// });
/// ```
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct UriServiceProvider;

impl UriServiceProvider {
    /// Creates a provider that reads [`UriConfig`].
    ///
    /// ```
    /// let _provider = laravel_rust_uri::UriServiceProvider::new();
    /// ```
    pub const fn new() -> Self {
        Self
    }
}

impl ServiceProvider for UriServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.singleton(|app: Container| async move {
            UriService::from_config(app.config().section::<UriConfig>())
                .map_err(|error| laravel::abort_with(500, error.to_string()))
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        app.resolve::<UriService>().await?;
        Ok(())
    }
}
