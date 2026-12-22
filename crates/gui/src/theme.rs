//! Tema visual estilo GTA VI (Vice Sunset / Leonida) e componentes desenhados com `egui::Painter`.
//!
//! Sem dependências externas nem imagens embutidas: gradientes, sol retrô fatiado, silhuetas de
//! palmeiras e botões com brilho neon são desenhados diretamente em vetores/malhas na GPU (wgpu),
//! mantendo nitidez em qualquer DPI e fallback limpo por software.

use eframe::egui::{
    self, Align2, Color32, CornerRadius, CursorIcon, FontId, Frame, Margin, Pos2, Rect, Response,
    RichText, Sense, Shape, Stroke, StrokeKind, TextStyle, Ui, Vec2, epaint,
};
use serde::{Deserialize, Serialize};

use crate::i18n::{ResolvedLang, tr};

/// Tema selecionado pelo usuário nas configurações da GUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    /// Paleta crepúsculo de Vice City / Leonida (magenta, coral, ouro e ciano elétrico).
    #[default]
    ViceSunset,
    /// Ultra-escuro minimalista com foco em ciano e violeta suave (confortável para uso noturno).
    LeonidaMidnight,
    /// Modo claro tropical ensolarado com alto contraste e acentos Vice.
    MiamiDaylight,
    /// Visual escuro padrão mais neutro.
    Classic,
}

impl ThemeMode {
    pub const ALL: [Self; 4] = [
        Self::ViceSunset,
        Self::LeonidaMidnight,
        Self::MiamiDaylight,
        Self::Classic,
    ];

    pub const fn label(self, lang: ResolvedLang) -> &'static str {
        match self {
            Self::ViceSunset => "Vice Sunset (GTA VI)",
            Self::LeonidaMidnight => "Leonida Midnight",
            Self::MiamiDaylight => tr(lang, "Miami Daylight (Claro)", "Miami Daylight (Light)"),
            Self::Classic => tr(lang, "Clássico escuro", "Classic dark"),
        }
    }

    pub const fn footer_title(self) -> &'static str {
        match self {
            Self::ViceSunset => "VICE SUNSET",
            Self::LeonidaMidnight => "LEONIDA NIGHT",
            Self::MiamiDaylight => "MIAMI DAYLIGHT",
            Self::Classic => "DRIVERCALANGO",
        }
    }

    pub const fn is_stylized(self) -> bool {
        !matches!(self, Self::Classic)
    }

    pub const fn palette(self) -> Palette {
        match self {
            Self::ViceSunset => Palette {
                bg_deep: BG_DEEP,
                bg_panel: BG_PANEL,
                bg_card: BG_CARD,
                bg_card_alt: BG_CARD_ALT,
                bg_well: BG_WELL,
                border: BORDER_SUBTLE,
                text_main: TEXT_MAIN,
                text_muted: TEXT_MUTED,
                text_dim: TEXT_DIM,
                accent_primary: VICE_PINK,
                accent_secondary: VICE_CYAN,
                ok: PALM_MINT,
                warn: SUNSET_GOLD,
                warn_strong: SUNSET_CORAL,
                error: HEAT_RED,
                info: VICE_CYAN,
                violet: LEONIDA_VIOLET,
                disabled_bg: Color32::from_rgb(35, 24, 56),
                disabled_fg: TEXT_DIM,
                is_light: false,
            },
            Self::LeonidaMidnight => Palette {
                bg_deep: Color32::from_rgb(7, 10, 18),
                bg_panel: Color32::from_rgb(12, 16, 28),
                bg_card: Color32::from_rgb(17, 23, 38),
                bg_card_alt: Color32::from_rgb(24, 33, 54),
                bg_well: Color32::from_rgb(5, 7, 13),
                border: Color32::from_rgb(38, 52, 82),
                text_main: Color32::from_rgb(236, 242, 255),
                text_muted: Color32::from_rgb(154, 170, 204),
                text_dim: Color32::from_rgb(126, 142, 178),
                accent_primary: VICE_CYAN,
                accent_secondary: LEONIDA_VIOLET,
                ok: PALM_MINT,
                warn: SUNSET_GOLD,
                warn_strong: SUNSET_CORAL,
                error: HEAT_RED,
                info: VICE_CYAN,
                violet: LEONIDA_VIOLET,
                disabled_bg: Color32::from_rgb(22, 29, 48),
                disabled_fg: Color32::from_rgb(126, 142, 178),
                is_light: false,
            },
            Self::MiamiDaylight => Palette {
                bg_deep: Color32::from_rgb(246, 243, 251),
                bg_panel: Color32::from_rgb(255, 252, 255),
                bg_card: Color32::from_rgb(255, 255, 255),
                bg_card_alt: Color32::from_rgb(240, 231, 250),
                bg_well: Color32::from_rgb(234, 228, 244),
                border: Color32::from_rgb(208, 194, 228),
                text_main: Color32::from_rgb(28, 18, 48),
                text_muted: Color32::from_rgb(84, 66, 114),
                text_dim: Color32::from_rgb(92, 76, 120),
                accent_primary: Color32::from_rgb(198, 22, 108),
                accent_secondary: Color32::from_rgb(0, 118, 140),
                ok: Color32::from_rgb(14, 124, 82),
                warn: Color32::from_rgb(166, 94, 0),
                warn_strong: Color32::from_rgb(196, 60, 22),
                error: Color32::from_rgb(194, 24, 62),
                info: Color32::from_rgb(0, 118, 140),
                violet: Color32::from_rgb(108, 48, 212),
                disabled_bg: Color32::from_rgb(232, 224, 242),
                disabled_fg: Color32::from_rgb(94, 80, 122),
                is_light: true,
            },
            Self::Classic => Palette {
                bg_deep: Color32::from_gray(24),
                bg_panel: Color32::from_gray(30),
                bg_card: Color32::from_gray(36),
                bg_card_alt: Color32::from_gray(46),
                bg_well: Color32::from_gray(18),
                border: Color32::from_gray(64),
                text_main: Color32::from_gray(238),
                text_muted: Color32::from_gray(176),
                text_dim: Color32::from_gray(152),
                accent_primary: Color32::from_rgb(92, 168, 255),
                accent_secondary: Color32::from_rgb(80, 212, 198),
                ok: Color32::from_rgb(94, 224, 152),
                warn: Color32::from_rgb(245, 192, 86),
                warn_strong: Color32::from_rgb(245, 128, 92),
                error: Color32::from_rgb(245, 92, 112),
                info: Color32::from_rgb(92, 196, 232),
                violet: Color32::from_rgb(166, 130, 245),
                disabled_bg: Color32::from_gray(42),
                disabled_fg: Color32::from_gray(144),
                is_light: false,
            },
        }
    }
}

/// Escala visual da interface (zoom do `egui`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiScale {
    Compact,
    #[default]
    Normal,
    Large,
    ExtraLarge,
}

impl UiScale {
    pub const ALL: [Self; 4] = [Self::Compact, Self::Normal, Self::Large, Self::ExtraLarge];

    pub const fn factor(self) -> f32 {
        match self {
            Self::Compact => 0.90,
            Self::Normal => 1.00,
            Self::Large => 1.15,
            Self::ExtraLarge => 1.30,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Compact => "90%",
            Self::Normal => "100%",
            Self::Large => "115%",
            Self::ExtraLarge => "130%",
        }
    }
}

/// Cores de superfície, texto e semântica derivadas do [`ThemeMode`] ativo.
#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub bg_deep: Color32,
    pub bg_panel: Color32,
    pub bg_card: Color32,
    pub bg_card_alt: Color32,
    pub bg_well: Color32,
    pub border: Color32,
    pub text_main: Color32,
    pub text_muted: Color32,
    pub text_dim: Color32,
    pub accent_primary: Color32,
    pub accent_secondary: Color32,
    pub ok: Color32,
    pub warn: Color32,
    pub warn_strong: Color32,
    pub error: Color32,
    pub info: Color32,
    pub violet: Color32,
    pub disabled_bg: Color32,
    pub disabled_fg: Color32,
    pub is_light: bool,
}

// --- Paleta Vice Sunset / Leonida ------------------------------------------------------------

pub const BG_DEEP: Color32 = Color32::from_rgb(13, 8, 24);
pub const BG_PANEL: Color32 = Color32::from_rgb(20, 12, 37);
pub const BG_CARD: Color32 = Color32::from_rgb(29, 18, 52);
pub const BG_CARD_ALT: Color32 = Color32::from_rgb(38, 24, 68);
pub const BG_WELL: Color32 = Color32::from_rgb(9, 5, 18);
pub const BORDER_SUBTLE: Color32 = Color32::from_rgb(60, 38, 98);

pub const VICE_PINK: Color32 = Color32::from_rgb(255, 59, 154);
pub const SUNSET_CORAL: Color32 = Color32::from_rgb(255, 122, 89);
pub const SUNSET_GOLD: Color32 = Color32::from_rgb(255, 194, 92);
pub const VICE_CYAN: Color32 = Color32::from_rgb(46, 242, 230);
pub const LEONIDA_VIOLET: Color32 = Color32::from_rgb(155, 92, 255);
pub const PALM_MINT: Color32 = Color32::from_rgb(53, 240, 168);
pub const HEAT_RED: Color32 = Color32::from_rgb(255, 77, 109);

pub const TEXT_MAIN: Color32 = Color32::from_rgb(250, 245, 255);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(184, 168, 216);
pub const TEXT_DIM: Color32 = Color32::from_rgb(150, 134, 186);

/// Aplica o tema e a escala escolhidos ao contexto do `egui`.
pub fn apply(ctx: &egui::Context, mode: ThemeMode, scale: UiScale) {
    let p = mode.palette();
    let mut style = egui::Style::default();
    style.spacing.item_spacing = Vec2::new(10.0, 8.0);
    style.spacing.button_padding = Vec2::new(14.0, 7.0);
    style.spacing.window_margin = Margin::same(16);
    style.spacing.combo_height = 240.0;
    style.spacing.scroll = egui::style::ScrollStyle::floating();

    style.text_styles.insert(
        TextStyle::Heading,
        FontId::new(22.0, egui::FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Body,
        FontId::new(14.0, egui::FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Button,
        FontId::new(13.5, egui::FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Small,
        FontId::new(12.0, egui::FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Monospace,
        FontId::new(12.5, egui::FontFamily::Monospace),
    );

    let mut visuals = if p.is_light {
        egui::Visuals::light()
    } else {
        egui::Visuals::dark()
    };
    if mode.is_stylized() {
        visuals.panel_fill = p.bg_deep;
        visuals.window_fill = p.bg_panel;
        visuals.extreme_bg_color = p.bg_well;
        visuals.faint_bg_color = if p.is_light {
            Color32::from_rgb(248, 244, 254)
        } else {
            p.bg_panel
        };
        visuals.code_bg_color = p.bg_well;
        visuals.override_text_color = Some(p.text_main);
        visuals.hyperlink_color = p.accent_secondary;
        visuals.warn_fg_color = p.warn;
        visuals.error_fg_color = p.error;
        visuals.window_corner_radius = CornerRadius::same(14);
        visuals.window_stroke = Stroke::new(1.5, p.accent_primary.gamma_multiply(0.55));
        visuals.menu_corner_radius = CornerRadius::same(10);

        visuals.selection.bg_fill =
            p.accent_primary
                .gamma_multiply(if p.is_light { 0.22 } else { 0.32 });
        visuals.selection.stroke = Stroke::new(1.5, p.accent_secondary);

        visuals.widgets.noninteractive.bg_fill = p.bg_panel;
        visuals.widgets.noninteractive.weak_bg_fill = p.bg_card;
        visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
        visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text_main);
        visuals.widgets.noninteractive.corner_radius = CornerRadius::same(8);

        visuals.widgets.inactive.bg_fill = p.bg_card;
        visuals.widgets.inactive.weak_bg_fill = p.bg_card;
        visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, p.border);
        visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, p.text_main);
        visuals.widgets.inactive.corner_radius = CornerRadius::same(8);

        visuals.widgets.hovered.bg_fill = p.bg_card_alt;
        visuals.widgets.hovered.weak_bg_fill = p.bg_card_alt;
        visuals.widgets.hovered.bg_stroke = Stroke::new(1.25, p.accent_secondary);
        visuals.widgets.hovered.fg_stroke = Stroke::new(1.5, p.text_main);
        visuals.widgets.hovered.corner_radius = CornerRadius::same(8);

        let active_bg = if p.is_light {
            Color32::from_rgb(248, 224, 240)
        } else {
            Color32::from_rgb(66, 24, 86)
        };
        visuals.widgets.active.bg_fill = active_bg;
        visuals.widgets.active.weak_bg_fill = active_bg;
        visuals.widgets.active.bg_stroke = Stroke::new(1.5, p.accent_primary);
        visuals.widgets.active.fg_stroke = Stroke::new(1.5, p.text_main);
        visuals.widgets.active.corner_radius = CornerRadius::same(8);

        visuals.widgets.open.bg_fill = p.bg_card_alt;
        visuals.widgets.open.weak_bg_fill = p.bg_card_alt;
        visuals.widgets.open.bg_stroke = Stroke::new(1.2, p.violet);
        visuals.widgets.open.fg_stroke = Stroke::new(1.0, p.text_main);
        visuals.widgets.open.corner_radius = CornerRadius::same(8);
    }

    style.visuals = visuals;
    let egui_theme = if p.is_light {
        egui::Theme::Light
    } else {
        egui::Theme::Dark
    };
    ctx.set_theme(egui_theme);
    ctx.set_style_of(egui_theme, style);
    ctx.set_zoom_factor(scale.factor());
}

// --- Primitivas de gradiente e arte Vice City ------------------------------------------------

/// Gradiente horizontal com múltiplas paradas (`t` em `0.0..=1.0`), renderizado por malha na GPU.
pub fn paint_h_gradient(painter: &egui::Painter, rect: Rect, stops: &[(f32, Color32)]) {
    if stops.len() < 2 || !rect.is_positive() {
        return;
    }
    let mut mesh = epaint::Mesh::default();
    let w = rect.width();
    for window in stops.windows(2) {
        let (t0, c0) = window[0];
        let (t1, c1) = window[1];
        let x0 = rect.left() + w * t0;
        let x1 = rect.left() + w * t1;
        let base = mesh.vertices.len() as u32;
        mesh.vertices.push(epaint::Vertex {
            pos: Pos2::new(x0, rect.top()),
            uv: epaint::WHITE_UV,
            color: c0,
        });
        mesh.vertices.push(epaint::Vertex {
            pos: Pos2::new(x1, rect.top()),
            uv: epaint::WHITE_UV,
            color: c1,
        });
        mesh.vertices.push(epaint::Vertex {
            pos: Pos2::new(x1, rect.bottom()),
            uv: epaint::WHITE_UV,
            color: c1,
        });
        mesh.vertices.push(epaint::Vertex {
            pos: Pos2::new(x0, rect.bottom()),
            uv: epaint::WHITE_UV,
            color: c0,
        });
        mesh.indices
            .extend_from_slice(&[base, base + 1, base + 2, base, base + 2, base + 3]);
    }
    painter.add(Shape::mesh(mesh));
}

/// Gradiente vertical com múltiplas paradas (`t` em `0.0..=1.0`).
pub fn paint_v_gradient(painter: &egui::Painter, rect: Rect, stops: &[(f32, Color32)]) {
    if stops.len() < 2 || !rect.is_positive() {
        return;
    }
    let mut mesh = epaint::Mesh::default();
    let h = rect.height();
    for window in stops.windows(2) {
        let (t0, c0) = window[0];
        let (t1, c1) = window[1];
        let y0 = rect.top() + h * t0;
        let y1 = rect.top() + h * t1;
        let base = mesh.vertices.len() as u32;
        mesh.vertices.push(epaint::Vertex {
            pos: Pos2::new(rect.left(), y0),
            uv: epaint::WHITE_UV,
            color: c0,
        });
        mesh.vertices.push(epaint::Vertex {
            pos: Pos2::new(rect.right(), y0),
            uv: epaint::WHITE_UV,
            color: c0,
        });
        mesh.vertices.push(epaint::Vertex {
            pos: Pos2::new(rect.right(), y1),
            uv: epaint::WHITE_UV,
            color: c1,
        });
        mesh.vertices.push(epaint::Vertex {
            pos: Pos2::new(rect.left(), y1),
            uv: epaint::WHITE_UV,
            color: c1,
        });
        mesh.indices
            .extend_from_slice(&[base, base + 1, base + 2, base, base + 2, base + 3]);
    }
    painter.add(Shape::mesh(mesh));
}

/// Faixa neon assinatura Vice City (`ciano → violeta → rosa → coral → ouro`).
pub fn paint_sunset_stripe(painter: &egui::Painter, rect: Rect) {
    paint_h_gradient(
        painter,
        rect,
        &[
            (0.0, VICE_CYAN),
            (0.26, LEONIDA_VIOLET),
            (0.55, VICE_PINK),
            (0.80, SUNSET_CORAL),
            (1.0, SUNSET_GOLD),
        ],
    );
}

fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |u: u8, v: u8| -> u8 { (f32::from(u) + (f32::from(v) - f32::from(u)) * t) as u8 };
    Color32::from_rgba_unmultiplied(
        mix(a.r(), b.r()),
        mix(a.g(), b.g()),
        mix(a.b(), b.b()),
        mix(a.a(), b.a()),
    )
}

/// Sol retrô fatiado (estilo pôster de GTA VI / Vice City), com halo e fendas horizontais.
pub fn paint_vice_sun(painter: &egui::Painter, center: Pos2, radius: f32) {
    // Halo difuso atrás do disco solar.
    for (mult, alpha) in [(1.55, 16), (1.30, 28), (1.12, 42)] {
        painter.circle_filled(
            center,
            radius * mult,
            Color32::from_rgba_unmultiplied(255, 72, 148, alpha),
        );
    }

    // Fatias horizontais do disco com gradiente ouro → coral → rosa e fendas na metade inferior.
    let slices = 22usize;
    let total_h = radius * 2.0;
    let slice_h = total_h / slices as f32;
    for i in 0..slices {
        let t = (i as f32 + 0.5) / slices as f32;
        // Fendas estilo synthwave/Vice na parte de baixo do sol.
        if t > 0.54 && i % 2 == 1 {
            continue;
        }
        let y_mid = center.y - radius + t * total_h;
        let dy = y_mid - center.y;
        let half_w = (radius * radius - dy * dy).max(0.0).sqrt();
        if half_w < 1.0 {
            continue;
        }
        let color = if t < 0.45 {
            lerp_color(SUNSET_GOLD, SUNSET_CORAL, t / 0.45)
        } else {
            lerp_color(SUNSET_CORAL, VICE_PINK, (t - 0.45) / 0.55)
        };
        let gap = if t > 0.54 { slice_h * 0.24 } else { 0.0 };
        let band = Rect::from_min_max(
            Pos2::new(center.x - half_w, y_mid - slice_h * 0.52 + gap * 0.5),
            Pos2::new(center.x + half_w, y_mid + slice_h * 0.52 - gap * 0.5),
        );
        painter.rect_filled(band, CornerRadius::same(1), color);
    }
}

/// Silhueta minimalista de palmeira de Vice City (tronco curvo + folhas em arco).
pub fn paint_palm_silhouette(
    painter: &egui::Painter,
    base: Pos2,
    height: f32,
    lean_x: f32,
    color: Color32,
) {
    let crown = Pos2::new(base.x + lean_x, base.y - height);
    let mid = Pos2::new(base.x + lean_x * 0.35, base.y - height * 0.52);

    // Tronco curvo desenhado em segmentos afinando até a copa.
    let segments = 8usize;
    let mut prev = base;
    for i in 1..=segments {
        let t = i as f32 / segments as f32;
        let omt = 1.0 - t;
        let p = Pos2::new(
            omt * omt * base.x + 2.0 * omt * t * mid.x + t * t * crown.x,
            omt * omt * base.y + 2.0 * omt * t * mid.y + t * t * crown.y,
        );
        let width = (1.0 - t * 0.55) * (height * 0.075).clamp(2.0, 7.0);
        painter.line_segment([prev, p], Stroke::new(width, color));
        prev = p;
    }

    // Copa: 6 folhas curvadas saindo da coroa.
    let fronds: [(f32, f32, f32); 6] = [
        (-0.95, -0.35, 0.46),
        (-0.78, -0.78, 0.42),
        (-0.22, -0.95, 0.36),
        (0.32, -0.92, 0.38),
        (0.84, -0.68, 0.44),
        (0.98, -0.22, 0.46),
    ];
    for (dx, dy, scale) in fronds {
        let len = height * scale;
        let tip = Pos2::new(crown.x + dx * len, crown.y + dy * len + len * 0.42);
        let ctrl = Pos2::new(crown.x + dx * len * 0.55, crown.y + dy * len * 0.85);
        let mut p0 = crown;
        for step in 1..=5 {
            let t = step as f32 / 5.0;
            let omt = 1.0 - t;
            let p1 = Pos2::new(
                omt * omt * crown.x + 2.0 * omt * t * ctrl.x + t * t * tip.x,
                omt * omt * crown.y + 2.0 * omt * t * ctrl.y + t * t * tip.y,
            );
            let thickness = (1.0 - t * 0.72) * (height * 0.055).clamp(1.6, 5.0);
            painter.line_segment([p0, p1], Stroke::new(thickness, color));
            p0 = p1;
        }
    }
}

/// Emblema compacto da marca no topo: ícone oficial de palmeira neon Vice + "DRIVER CALANGO".
pub fn brand_logo(ui: &mut Ui, icon: &egui::TextureHandle, mode: ThemeMode) {
    let p = mode.palette();
    let stylized = mode.is_stylized();
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        let (emblem_rect, _) = ui.allocate_exact_size(Vec2::new(36.0, 36.0), Sense::hover());
        let painter = ui.painter_at(emblem_rect);
        painter.image(
            icon.id(),
            emblem_rect,
            Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
            Color32::WHITE,
        );
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                ui.label(
                    RichText::new("DRIVER")
                        .font(FontId::proportional(19.0))
                        .strong()
                        .color(p.text_main),
                );
                ui.label(
                    RichText::new("CALANGO")
                        .font(FontId::proportional(19.0))
                        .strong()
                        .color(if stylized {
                            p.accent_primary
                        } else {
                            Color32::LIGHT_BLUE
                        }),
                );
                if stylized {
                    let badge_text = match mode {
                        ThemeMode::ViceSunset => "VICE",
                        ThemeMode::LeonidaMidnight => "NIGHT",
                        ThemeMode::MiamiDaylight => "DAY",
                        ThemeMode::Classic => "",
                    };
                    pill(
                        ui,
                        badge_text,
                        if p.is_light {
                            p.accent_primary
                        } else {
                            SUNSET_GOLD
                        },
                        p.accent_primary.gamma_multiply(0.16),
                        p.accent_primary.gamma_multiply(0.75),
                    );
                }
            });
            ui.label(
                RichText::new("LEONIDA EDITION · DRIVERS, FIRMWARE & APPS")
                    .font(FontId::proportional(9.5))
                    .color(if stylized {
                        p.accent_secondary
                    } else {
                        Color32::GRAY
                    }),
            );
        });
    });
}

// --- Componentes reutilizáveis ---------------------------------------------------------------

pub fn card_frame_mode(mode: ThemeMode) -> Frame {
    let p = mode.palette();
    if mode.is_stylized() {
        Frame::new()
            .fill(p.bg_card)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::same(14))
    } else {
        Frame::new()
            .fill(p.bg_card)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::same(12))
    }
}

fn paint_focus_ring(ui: &Ui, rect: Rect, radius: CornerRadius, response: &Response, p: Palette) {
    if response.has_focus() {
        ui.painter().rect_stroke(
            rect.expand(1.5),
            radius,
            Stroke::new(2.0, p.accent_secondary),
            StrokeKind::Outside,
        );
    }
}

/// Cartão que sempre ocupa 100% da largura disponível (elimina cards desalinhados em ScrollArea).
pub fn full_card<R>(
    ui: &mut Ui,
    mode: ThemeMode,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> egui::InnerResponse<R> {
    card_frame_mode(mode).show(ui, |ui| {
        ui.set_width(ui.available_width());
        add_contents(ui)
    })
}

pub fn terminal_frame(mode: ThemeMode) -> Frame {
    let p = mode.palette();
    let stylized = mode.is_stylized();
    // Terminal sempre usa fundo escuro legível: respeita o tom do tema escuro ativo.
    let fill = if p.is_light {
        Color32::from_rgb(20, 14, 34)
    } else {
        p.bg_well
    };
    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(
            1.0,
            if stylized {
                p.accent_secondary.gamma_multiply(0.45)
            } else {
                p.border
            },
        ))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(12))
}

pub fn pill(ui: &mut Ui, text: &str, fg: Color32, bg: Color32, border: Color32) {
    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(99))
        .inner_margin(Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.label(
                RichText::new(text)
                    .font(FontId::proportional(11.5))
                    .strong()
                    .color(fg),
            );
        });
}

/// Botão principal com gradiente Vice Sunset (`rosa → coral → ouro`) e brilho no hover.
pub fn gradient_button(ui: &mut Ui, label: &str, enabled: bool, mode: ThemeMode) -> Response {
    if !mode.is_stylized() {
        let resp = ui.add_enabled(enabled, egui::Button::new(RichText::new(label).strong()));
        return if enabled {
            resp.on_hover_cursor(CursorIcon::PointingHand)
        } else {
            resp
        };
    }
    let p = mode.palette();
    let font = FontId::proportional(13.5);
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font, Color32::WHITE);
    let desired = Vec2::new(
        (galley.size().x + 28.0).max(110.0),
        (galley.size().y + 16.0).max(34.0),
    );
    let (rect, mut response) = if enabled {
        ui.allocate_exact_size(desired, Sense::click())
    } else {
        ui.add_enabled_ui(false, |ui| ui.allocate_exact_size(desired, Sense::hover()))
            .inner
    };
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, label));
    if enabled {
        response = response.on_hover_cursor(CursorIcon::PointingHand);
    }
    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        let radius = CornerRadius::same(9);
        if enabled {
            let hovered = response.hovered();
            let pressed = response.is_pointer_button_down_on();
            if hovered {
                painter.rect_filled(
                    rect.expand(2.5),
                    CornerRadius::same(11),
                    VICE_PINK.gamma_multiply(0.28),
                );
            }
            let inner = rect.shrink(1.0);
            let (c0, c1, c2) = if pressed {
                (
                    Color32::from_rgb(220, 42, 130),
                    Color32::from_rgb(225, 96, 68),
                    Color32::from_rgb(230, 165, 68),
                )
            } else if hovered {
                (
                    Color32::from_rgb(255, 84, 174),
                    Color32::from_rgb(255, 142, 102),
                    Color32::from_rgb(255, 212, 118),
                )
            } else {
                (VICE_PINK, SUNSET_CORAL, SUNSET_GOLD)
            };
            // Fundo arredondado + gradiente recortado.
            painter.rect_filled(rect, radius, c0);
            let clipped = ui.painter_at(inner);
            paint_h_gradient(&clipped, inner, &[(0.0, c0), (0.55, c1), (1.0, c2)]);
            painter.rect_stroke(
                rect,
                radius,
                Stroke::new(
                    if hovered { 1.4 } else { 1.0 },
                    if hovered {
                        Color32::from_rgba_unmultiplied(255, 245, 230, 210)
                    } else {
                        SUNSET_GOLD.gamma_multiply(0.65)
                    },
                ),
                StrokeKind::Inside,
            );
            painter.text(
                rect.center(),
                Align2::CENTER_CENTER,
                label,
                FontId::proportional(13.5),
                Color32::from_rgb(20, 8, 28),
            );
            paint_focus_ring(ui, rect, radius, &response, p);
        } else {
            painter.rect_filled(rect, radius, p.disabled_bg);
            painter.rect_stroke(rect, radius, Stroke::new(1.0, p.border), StrokeKind::Inside);
            painter.text(
                rect.center(),
                Align2::CENTER_CENTER,
                label,
                FontId::proportional(13.5),
                p.disabled_fg,
            );
        }
    }
    response
}

/// Botão secundário com contorno ciano neon.
pub fn cyan_button(ui: &mut Ui, label: &str, enabled: bool, mode: ThemeMode) -> Response {
    if !mode.is_stylized() {
        let resp = ui.add_enabled(enabled, egui::Button::new(label));
        return if enabled {
            resp.on_hover_cursor(CursorIcon::PointingHand)
        } else {
            resp
        };
    }
    let p = mode.palette();
    let accent = p.accent_secondary;
    let font = FontId::proportional(13.0);
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font.clone(), accent);
    let desired = Vec2::new(
        (galley.size().x + 24.0).max(88.0),
        (galley.size().y + 14.0).max(32.0),
    );
    let (rect, mut response) = if enabled {
        ui.allocate_exact_size(desired, Sense::click())
    } else {
        ui.add_enabled_ui(false, |ui| ui.allocate_exact_size(desired, Sense::hover()))
            .inner
    };
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, label));
    if enabled {
        response = response.on_hover_cursor(CursorIcon::PointingHand);
    }
    if ui.is_rect_visible(rect) {
        let hovered = enabled && response.hovered();
        let fill = if !enabled {
            p.disabled_bg
        } else if response.is_pointer_button_down_on() {
            accent.gamma_multiply(0.24)
        } else if hovered {
            accent.gamma_multiply(0.14)
        } else {
            p.bg_card
        };
        let stroke = if !enabled {
            Stroke::new(1.0, p.border)
        } else {
            Stroke::new(
                if hovered { 1.4 } else { 1.0 },
                if hovered {
                    accent
                } else {
                    accent.gamma_multiply(0.65)
                },
            )
        };
        let fg = if !enabled {
            p.disabled_fg
        } else if hovered {
            p.text_main
        } else {
            accent
        };
        let painter = ui.painter();
        painter.rect_filled(rect, CornerRadius::same(8), fill);
        painter.rect_stroke(rect, CornerRadius::same(8), stroke, StrokeKind::Inside);
        painter.text(rect.center(), Align2::CENTER_CENTER, label, font, fg);
        if enabled {
            paint_focus_ring(ui, rect, CornerRadius::same(8), &response, p);
        }
    }
    response
}

/// Botão de ação destrutiva (ex.: apagar backups antigos) com contorno vermelho-neon.
pub fn danger_button(ui: &mut Ui, label: &str, enabled: bool, mode: ThemeMode) -> Response {
    let p = mode.palette();
    if !mode.is_stylized() {
        let resp = ui.add_enabled(
            enabled,
            egui::Button::new(RichText::new(label).color(p.error)),
        );
        return if enabled {
            resp.on_hover_cursor(CursorIcon::PointingHand)
        } else {
            resp
        };
    }
    let font = FontId::proportional(13.0);
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font.clone(), p.error);
    let desired = Vec2::new(
        (galley.size().x + 24.0).max(96.0),
        (galley.size().y + 14.0).max(32.0),
    );
    let (rect, mut response) = if enabled {
        ui.allocate_exact_size(desired, Sense::click())
    } else {
        ui.add_enabled_ui(false, |ui| ui.allocate_exact_size(desired, Sense::hover()))
            .inner
    };
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, label));
    if enabled {
        response = response.on_hover_cursor(CursorIcon::PointingHand);
    }
    if ui.is_rect_visible(rect) {
        let hovered = enabled && response.hovered();
        let fill = if !enabled {
            p.disabled_bg
        } else if response.is_pointer_button_down_on() {
            p.error.gamma_multiply(0.28)
        } else if hovered {
            p.error.gamma_multiply(0.16)
        } else {
            p.bg_card
        };
        let stroke = if !enabled {
            Stroke::new(1.0, p.border)
        } else {
            Stroke::new(
                if hovered { 1.4 } else { 1.0 },
                if hovered {
                    p.error
                } else {
                    p.error.gamma_multiply(0.65)
                },
            )
        };
        let fg = if !enabled {
            p.disabled_fg
        } else if hovered {
            p.text_main
        } else {
            p.error
        };
        let painter = ui.painter();
        painter.rect_filled(rect, CornerRadius::same(8), fill);
        painter.rect_stroke(rect, CornerRadius::same(8), stroke, StrokeKind::Inside);
        painter.text(rect.center(), Align2::CENTER_CENTER, label, font, fg);
        if enabled {
            paint_focus_ring(ui, rect, CornerRadius::same(8), &response, p);
        }
    }
    response
}

/// Ícones vetoriais desenhados com `egui::Painter` para as abas da barra lateral.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TabIcon {
    Overview,
    Devices,
    Updates,
    Backups,
    History,
    Log,
    Settings,
}

/// Ícones vetoriais compactos para classes de hardware na tabela de Dispositivos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceIcon {
    Display,
    Network,
    Wireless,
    Bluetooth,
    Audio,
    Storage,
    Usb,
    Input,
    Camera,
    Printer,
    Firmware,
    System,
}

pub fn paint_tab_icon(painter: &egui::Painter, c: Pos2, icon: TabIcon, color: Color32) {
    let s = Stroke::new(1.5, color);
    match icon {
        TabIcon::Overview => {
            for (dx, dy) in [(-5.0, -5.0), (1.0, -5.0), (-5.0, 1.0), (1.0, 1.0)] {
                let r = Rect::from_min_size(Pos2::new(c.x + dx, c.y + dy), Vec2::splat(4.0));
                painter.rect_stroke(r, CornerRadius::same(1), s, StrokeKind::Middle);
            }
        }
        TabIcon::Devices => {
            let body = Rect::from_center_size(c, Vec2::splat(8.0));
            painter.rect_stroke(body, CornerRadius::same(2), s, StrokeKind::Middle);
            painter.rect_filled(
                Rect::from_center_size(c, Vec2::splat(2.6)),
                CornerRadius::same(1),
                color,
            );
            for offset in [-2.0_f32, 2.0] {
                painter.line_segment(
                    [
                        Pos2::new(c.x + offset, body.top() - 2.4),
                        Pos2::new(c.x + offset, body.top()),
                    ],
                    s,
                );
                painter.line_segment(
                    [
                        Pos2::new(c.x + offset, body.bottom()),
                        Pos2::new(c.x + offset, body.bottom() + 2.4),
                    ],
                    s,
                );
                painter.line_segment(
                    [
                        Pos2::new(body.left() - 2.4, c.y + offset),
                        Pos2::new(body.left(), c.y + offset),
                    ],
                    s,
                );
                painter.line_segment(
                    [
                        Pos2::new(body.right(), c.y + offset),
                        Pos2::new(body.right() + 2.4, c.y + offset),
                    ],
                    s,
                );
            }
        }
        TabIcon::Updates => {
            // Seta de atualização para cima com base.
            painter.line_segment([Pos2::new(c.x, c.y + 3.5), Pos2::new(c.x, c.y - 5.0)], s);
            painter.line_segment(
                [Pos2::new(c.x - 3.6, c.y - 1.2), Pos2::new(c.x, c.y - 5.0)],
                s,
            );
            painter.line_segment(
                [Pos2::new(c.x + 3.6, c.y - 1.2), Pos2::new(c.x, c.y - 5.0)],
                s,
            );
            painter.line_segment(
                [
                    Pos2::new(c.x - 5.0, c.y + 5.5),
                    Pos2::new(c.x + 5.0, c.y + 5.5),
                ],
                s,
            );
        }
        TabIcon::Backups => {
            // Escudo com check.
            let pts = vec![
                Pos2::new(c.x, c.y - 6.0),
                Pos2::new(c.x + 5.0, c.y - 3.8),
                Pos2::new(c.x + 4.4, c.y + 1.4),
                Pos2::new(c.x, c.y + 6.0),
                Pos2::new(c.x - 4.4, c.y + 1.4),
                Pos2::new(c.x - 5.0, c.y - 3.8),
                Pos2::new(c.x, c.y - 6.0),
            ];
            painter.add(Shape::line(pts, s));
            painter.line_segment(
                [
                    Pos2::new(c.x - 2.0, c.y + 0.2),
                    Pos2::new(c.x - 0.3, c.y + 2.0),
                ],
                s,
            );
            painter.line_segment(
                [
                    Pos2::new(c.x - 0.3, c.y + 2.0),
                    Pos2::new(c.x + 2.5, c.y - 1.6),
                ],
                s,
            );
        }
        TabIcon::History => {
            painter.circle_stroke(c, 5.8, s);
            painter.line_segment([c, Pos2::new(c.x, c.y - 3.2)], s);
            painter.line_segment([c, Pos2::new(c.x + 2.5, c.y + 1.4)], s);
        }
        TabIcon::Log => {
            let box_r = Rect::from_center_size(c, Vec2::new(12.0, 10.0));
            painter.rect_stroke(box_r, CornerRadius::same(2), s, StrokeKind::Middle);
            painter.line_segment(
                [Pos2::new(c.x - 3.4, c.y - 2.0), Pos2::new(c.x - 1.0, c.y)],
                s,
            );
            painter.line_segment(
                [Pos2::new(c.x - 3.4, c.y + 2.0), Pos2::new(c.x - 1.0, c.y)],
                s,
            );
            painter.line_segment(
                [
                    Pos2::new(c.x + 0.6, c.y + 2.0),
                    Pos2::new(c.x + 3.6, c.y + 2.0),
                ],
                s,
            );
        }
        TabIcon::Settings => {
            // Sliders horizontais (minimalista e nítido).
            for (dy, knob_x) in [(-3.8_f32, -2.0_f32), (0.0, 2.2), (3.8, -1.0)] {
                painter.line_segment(
                    [
                        Pos2::new(c.x - 5.5, c.y + dy),
                        Pos2::new(c.x + 5.5, c.y + dy),
                    ],
                    Stroke::new(1.3, color.gamma_multiply(0.75)),
                );
                painter.circle_filled(Pos2::new(c.x + knob_x, c.y + dy), 2.0, color);
            }
        }
    }
}

/// Desenha um pequeno ícone vetorial de 14×14 para a classe do dispositivo.
pub fn paint_device_icon(ui: &mut Ui, icon: DeviceIcon, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }
    let painter = ui.painter();
    let c = rect.center();
    let s = Stroke::new(1.35, color);
    match icon {
        DeviceIcon::Display => {
            let screen = Rect::from_center_size(Pos2::new(c.x, c.y - 1.2), Vec2::new(12.0, 8.5));
            painter.rect_stroke(screen, CornerRadius::same(1), s, StrokeKind::Middle);
            painter.line_segment(
                [
                    Pos2::new(c.x - 3.0, c.y + 5.5),
                    Pos2::new(c.x + 3.0, c.y + 5.5),
                ],
                s,
            );
            painter.line_segment(
                [Pos2::new(c.x, screen.bottom()), Pos2::new(c.x, c.y + 5.5)],
                s,
            );
        }
        DeviceIcon::Wireless => {
            painter.circle_filled(Pos2::new(c.x, c.y + 4.0), 1.6, color);
            for r in [4.2_f32, 7.2] {
                let mut pts = Vec::with_capacity(9);
                for i in 0..=8 {
                    let a = -std::f32::consts::FRAC_PI_4 * 3.0
                        + (std::f32::consts::FRAC_PI_2) * (i as f32 / 8.0);
                    pts.push(Pos2::new(c.x + r * a.cos(), c.y + 4.0 + r * a.sin()));
                }
                painter.add(Shape::line(pts, s));
            }
        }
        DeviceIcon::Network => {
            let top = Rect::from_center_size(Pos2::new(c.x, c.y - 4.0), Vec2::new(5.0, 4.0));
            let bl = Rect::from_center_size(Pos2::new(c.x - 4.0, c.y + 4.0), Vec2::new(4.5, 3.5));
            let br = Rect::from_center_size(Pos2::new(c.x + 4.0, c.y + 4.0), Vec2::new(4.5, 3.5));
            for r in [top, bl, br] {
                painter.rect_stroke(r, CornerRadius::same(1), s, StrokeKind::Middle);
            }
            painter.line_segment([Pos2::new(c.x, top.bottom()), Pos2::new(c.x, c.y + 0.5)], s);
            painter.line_segment(
                [
                    Pos2::new(c.x - 4.0, c.y + 0.5),
                    Pos2::new(c.x + 4.0, c.y + 0.5),
                ],
                s,
            );
            painter.line_segment(
                [
                    Pos2::new(c.x - 4.0, c.y + 0.5),
                    Pos2::new(c.x - 4.0, bl.top()),
                ],
                s,
            );
            painter.line_segment(
                [
                    Pos2::new(c.x + 4.0, c.y + 0.5),
                    Pos2::new(c.x + 4.0, br.top()),
                ],
                s,
            );
        }
        DeviceIcon::Bluetooth => {
            let pts = vec![
                Pos2::new(c.x - 3.0, c.y - 2.5),
                Pos2::new(c.x + 3.0, c.y + 2.5),
                Pos2::new(c.x, c.y + 5.5),
                Pos2::new(c.x, c.y - 5.5),
                Pos2::new(c.x + 3.0, c.y - 2.5),
                Pos2::new(c.x - 3.0, c.y + 2.5),
            ];
            painter.add(Shape::line(pts, s));
        }
        DeviceIcon::Audio => {
            let pts = vec![
                Pos2::new(c.x - 5.0, c.y - 2.0),
                Pos2::new(c.x - 2.0, c.y - 2.0),
                Pos2::new(c.x + 1.5, c.y - 5.0),
                Pos2::new(c.x + 1.5, c.y + 5.0),
                Pos2::new(c.x - 2.0, c.y + 2.0),
                Pos2::new(c.x - 5.0, c.y + 2.0),
                Pos2::new(c.x - 5.0, c.y - 2.0),
            ];
            painter.add(Shape::line(pts, s));
            painter.line_segment(
                [
                    Pos2::new(c.x + 4.2, c.y - 2.2),
                    Pos2::new(c.x + 4.2, c.y + 2.2),
                ],
                s,
            );
        }
        DeviceIcon::Storage => {
            let box_r = Rect::from_center_size(c, Vec2::new(11.0, 9.0));
            painter.rect_stroke(box_r, CornerRadius::same(2), s, StrokeKind::Middle);
            painter.line_segment(
                [
                    Pos2::new(box_r.left() + 1.5, c.y + 1.5),
                    Pos2::new(box_r.right() - 1.5, c.y + 1.5),
                ],
                s,
            );
            painter.circle_filled(Pos2::new(box_r.right() - 3.0, c.y - 1.5), 1.2, color);
        }
        DeviceIcon::Usb => {
            painter.line_segment([Pos2::new(c.x, c.y + 5.5), Pos2::new(c.x, c.y - 5.0)], s);
            painter.line_segment(
                [Pos2::new(c.x, c.y + 1.0), Pos2::new(c.x - 4.0, c.y - 2.0)],
                s,
            );
            painter.line_segment(
                [Pos2::new(c.x, c.y - 0.5), Pos2::new(c.x + 4.0, c.y - 3.0)],
                s,
            );
            painter.circle_filled(Pos2::new(c.x, c.y + 5.2), 1.8, color);
            painter.circle_filled(Pos2::new(c.x - 4.0, c.y - 2.0), 1.3, color);
            painter.circle_filled(Pos2::new(c.x + 4.0, c.y - 3.0), 1.3, color);
        }
        DeviceIcon::Camera => {
            let box_r = Rect::from_center_size(Pos2::new(c.x, c.y + 0.8), Vec2::new(12.0, 8.5));
            painter.rect_stroke(box_r, CornerRadius::same(2), s, StrokeKind::Middle);
            painter.circle_stroke(Pos2::new(c.x, c.y + 0.8), 2.4, s);
        }
        DeviceIcon::Printer => {
            let mid = Rect::from_center_size(c, Vec2::new(12.0, 6.0));
            painter.rect_stroke(mid, CornerRadius::same(1), s, StrokeKind::Middle);
            painter.rect_stroke(
                Rect::from_center_size(Pos2::new(c.x, c.y - 4.5), Vec2::new(7.0, 3.0)),
                CornerRadius::ZERO,
                s,
                StrokeKind::Middle,
            );
            painter.rect_stroke(
                Rect::from_center_size(Pos2::new(c.x, c.y + 4.5), Vec2::new(7.0, 3.0)),
                CornerRadius::ZERO,
                s,
                StrokeKind::Middle,
            );
        }
        DeviceIcon::Input => {
            let r = Rect::from_center_size(c, Vec2::new(12.5, 8.5));
            painter.rect_stroke(r, CornerRadius::same(2), s, StrokeKind::Middle);
            for dx in [-3.5_f32, 0.0, 3.5] {
                painter.circle_filled(Pos2::new(c.x + dx, c.y - 1.2), 1.0, color);
            }
            painter.line_segment(
                [
                    Pos2::new(c.x - 3.0, c.y + 1.8),
                    Pos2::new(c.x + 3.0, c.y + 1.8),
                ],
                s,
            );
        }
        DeviceIcon::Firmware | DeviceIcon::System => {
            paint_tab_icon(painter, c, TabIcon::Devices, color);
        }
    }
}

/// Botão de aba na barra lateral, com ícone vetorial, faixa neon ativa e badge numérico opcional.
pub fn sidebar_tab(
    ui: &mut Ui,
    selected: bool,
    icon: TabIcon,
    label: &str,
    badge: Option<(&str, Color32)>,
    mode: ThemeMode,
) -> Response {
    let p = mode.palette();
    if !mode.is_stylized() {
        let text = match badge {
            Some((b, _)) => format!("{label} ({b})"),
            None => label.to_owned(),
        };
        return ui.selectable_label(selected, text);
    }
    let desired = Vec2::new(ui.available_width().max(196.0), 38.0);
    let (rect, response) = ui.allocate_exact_size(desired, Sense::click());
    response.widget_info(|| egui::WidgetInfo::selected(egui::Role::Tab, true, selected, label));
    let response = response.on_hover_cursor(CursorIcon::PointingHand);
    if ui.is_rect_visible(rect) {
        let hovered = response.hovered();
        let hover_t =
            ui.ctx()
                .animate_bool_with_time(response.id.with("hover"), hovered || selected, 0.14);
        let painter = ui.painter();
        let radius = CornerRadius::same(9);
        if selected {
            painter.rect_filled(rect, radius, p.bg_card_alt);
            painter.rect_stroke(
                rect,
                radius,
                Stroke::new(1.1, p.accent_primary.gamma_multiply(0.65)),
                StrokeKind::Inside,
            );
            let accent = Rect::from_min_max(
                Pos2::new(rect.left() + 3.0, rect.top() + 6.0),
                Pos2::new(rect.left() + 7.0, rect.bottom() - 6.0),
            );
            paint_v_gradient(
                painter,
                accent,
                &[
                    (0.0, SUNSET_GOLD),
                    (0.5, SUNSET_CORAL),
                    (1.0, p.accent_primary),
                ],
            );
        } else if hover_t > 0.01 {
            let hover_fill = if p.is_light {
                lerp_color(p.bg_panel, p.bg_card_alt, hover_t)
            } else {
                p.bg_card.gamma_multiply(hover_t)
            };
            painter.rect_filled(rect, radius, hover_fill);
            painter.rect_stroke(
                rect,
                radius,
                Stroke::new(1.0, p.accent_secondary.gamma_multiply(0.45 * hover_t)),
                StrokeKind::Inside,
            );
        }

        let icon_color = if selected {
            p.accent_secondary
        } else if hovered {
            p.text_main
        } else {
            p.text_muted
        };
        paint_tab_icon(
            painter,
            Pos2::new(rect.left() + 22.0, rect.center().y),
            icon,
            icon_color,
        );

        let badge_metrics = badge.map(|(badge_text, color)| {
            let galley = painter.layout_no_wrap(
                badge_text.to_owned(),
                FontId::proportional(11.0),
                Color32::WHITE,
            );
            let pill_w = (galley.size().x + 12.0).max(22.0);
            (badge_text, color, pill_w)
        });
        let text_right = match badge_metrics {
            Some((_, _, pill_w)) => rect.right() - pill_w - 14.0,
            None => rect.right() - 8.0,
        };
        let text_clip = Rect::from_min_max(
            Pos2::new(rect.left() + 36.0, rect.top()),
            Pos2::new(text_right.max(rect.left() + 44.0), rect.bottom()),
        );
        let text_color = if selected || hovered {
            p.text_main
        } else {
            p.text_muted
        };
        painter.with_clip_rect(text_clip).text(
            Pos2::new(rect.left() + 38.0, rect.center().y),
            Align2::LEFT_CENTER,
            label,
            FontId::proportional(if selected { 14.0 } else { 13.5 }),
            text_color,
        );

        if let Some((badge_text, color, pill_w)) = badge_metrics {
            let pill_rect = Rect::from_min_max(
                Pos2::new(rect.right() - pill_w - 8.0, rect.center().y - 9.0),
                Pos2::new(rect.right() - 8.0, rect.center().y + 9.0),
            );
            painter.rect_filled(
                pill_rect,
                CornerRadius::same(9),
                color.gamma_multiply(if p.is_light { 0.14 } else { 0.24 }),
            );
            painter.rect_stroke(
                pill_rect,
                CornerRadius::same(9),
                Stroke::new(1.0, color.gamma_multiply(0.8)),
                StrokeKind::Inside,
            );
            painter.text(
                pill_rect.center(),
                Align2::CENTER_CENTER,
                badge_text,
                FontId::proportional(11.0),
                color,
            );
        }
        paint_focus_ring(ui, rect, CornerRadius::same(9), &response, p);
    }
    response
}

/// Cartão de métrica (KPI) clicável com hover glow suave no painel de Visão geral.
pub fn kpi_card(
    ui: &mut Ui,
    accent: Color32,
    title: &str,
    value: &str,
    subtitle: &str,
    min_width: f32,
    mode: ThemeMode,
) -> Response {
    let p = mode.palette();
    let stylized = mode.is_stylized();
    let frame = card_frame_mode(mode).inner_margin(Margin::same(14));
    let inner_w = (min_width - 28.0).max(140.0);
    let inner = frame.show(ui, |ui| {
        ui.set_width(inner_w);
        ui.set_min_height(84.0);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 4.0;
            ui.label(
                RichText::new(title.to_uppercase())
                    .font(FontId::proportional(10.5))
                    .strong()
                    .color(p.text_muted),
            );
            ui.label(
                RichText::new(value)
                    .font(FontId::proportional(27.0))
                    .strong()
                    .color(if stylized { accent } else { p.text_main }),
            );
            ui.label(
                RichText::new(subtitle)
                    .font(FontId::proportional(11.5))
                    .color(p.text_dim),
            );
        });
    });
    let response = inner
        .response
        .interact(Sense::click())
        .on_hover_cursor(CursorIcon::PointingHand);
    response.widget_info(|| {
        egui::WidgetInfo::labeled(
            egui::Role::Button,
            true,
            format!("{title}: {value} ({subtitle})"),
        )
    });
    if stylized {
        let rect = response.rect;
        let hover_t = ui.ctx().animate_bool_with_time(
            response.id.with("kpi-hover"),
            response.hovered(),
            0.14,
        );
        if hover_t > 0.01 {
            ui.painter().rect_stroke(
                rect,
                CornerRadius::same(12),
                Stroke::new(1.5, accent.gamma_multiply(0.75 * hover_t)),
                StrokeKind::Inside,
            );
        }
        let top_bar = Rect::from_min_max(
            Pos2::new(rect.left() + 12.0, rect.top() + 1.0),
            Pos2::new(rect.right() - 12.0, rect.top() + 3.5),
        );
        ui.painter()
            .rect_filled(top_bar, CornerRadius::same(2), accent);
        paint_focus_ring(ui, rect, CornerRadius::same(12), &response, p);
    } else {
        paint_focus_ring(ui, response.rect, CornerRadius::same(8), &response, p);
    }
    response
}

/// Chip clicável para filtros rápidos (Dispositivos e Atualizações).
pub fn filter_chip(
    ui: &mut Ui,
    selected: bool,
    label: &str,
    accent: Color32,
    mode: ThemeMode,
) -> Response {
    let p = mode.palette();
    let font = FontId::proportional(12.0);
    let fg = if selected { accent } else { p.text_muted };
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font.clone(), fg);
    let desired = Vec2::new(galley.size().x + 20.0, 26.0);
    let (rect, response) = ui.allocate_exact_size(desired, Sense::click());
    response.widget_info(|| egui::WidgetInfo::selected(egui::Role::Button, true, selected, label));
    let response = response.on_hover_cursor(CursorIcon::PointingHand);
    if ui.is_rect_visible(rect) {
        let hovered = response.hovered();
        let bg = if selected {
            accent.gamma_multiply(if p.is_light { 0.16 } else { 0.22 })
        } else if hovered {
            p.bg_card_alt
        } else {
            p.bg_card
        };
        let border = if selected {
            Stroke::new(1.3, accent.gamma_multiply(0.85))
        } else if hovered {
            Stroke::new(1.0, p.accent_secondary.gamma_multiply(0.55))
        } else {
            Stroke::new(1.0, p.border)
        };
        let painter = ui.painter();
        painter.rect_filled(rect, CornerRadius::same(99), bg);
        painter.rect_stroke(rect, CornerRadius::same(99), border, StrokeKind::Inside);
        painter.text(
            rect.center(),
            Align2::CENTER_CENTER,
            label,
            font,
            if selected {
                accent
            } else if hovered {
                p.text_main
            } else {
                p.text_muted
            },
        );
        paint_focus_ring(ui, rect, CornerRadius::same(99), &response, p);
    }
    response
}

/// Anel de Saúde Neon (medidor circular vetorial na Visão geral).
pub fn paint_health_ring(
    ui: &mut Ui,
    score_pct: u8,
    status_text: &str,
    subtitle: &str,
    accent: Color32,
    mode: ThemeMode,
) {
    let p = mode.palette();
    ui.vertical_centered(|ui| {
        let size = 104.0;
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
        if ui.is_rect_visible(rect) {
            let painter = ui.painter();
            let center = rect.center();
            let radius = 42.0;
            // Trilha de fundo.
            painter.circle_stroke(center, radius, Stroke::new(8.0, p.bg_well));
            painter.circle_stroke(
                center,
                radius,
                Stroke::new(1.0, p.border.gamma_multiply(0.8)),
            );
            // Arco preenchido com brilho suave.
            let frac = f32::from(score_pct.min(100)) / 100.0;
            let segments = 48usize;
            let active = ((segments as f32) * frac).round() as usize;
            if active > 0 {
                let start = -std::f32::consts::FRAC_PI_2;
                let mut pts = Vec::with_capacity(active + 1);
                for i in 0..=active {
                    let angle = start + std::f32::consts::TAU * (i as f32 / segments as f32);
                    pts.push(Pos2::new(
                        center.x + radius * angle.cos(),
                        center.y + radius * angle.sin(),
                    ));
                }
                painter.add(Shape::line(
                    pts.clone(),
                    Stroke::new(11.0, accent.gamma_multiply(0.22)),
                ));
                painter.add(Shape::line(pts, Stroke::new(6.5, accent)));
            }
            painter.text(
                Pos2::new(center.x, center.y - 6.0),
                Align2::CENTER_CENTER,
                format!("{score_pct}%"),
                FontId::proportional(20.0),
                p.text_main,
            );
            painter.text(
                Pos2::new(center.x, center.y + 13.0),
                Align2::CENTER_CENTER,
                status_text,
                FontId::proportional(9.5),
                accent,
            );
        }
        ui.label(RichText::new(subtitle).small().color(p.text_muted));
    });
}

/// Card central ilustrado para estados vazios (tudo em dia, sem backups, sem histórico).
pub fn empty_state_card(
    ui: &mut Ui,
    accent: Color32,
    title: &str,
    subtitle: &str,
    mode: ThemeMode,
) {
    let p = mode.palette();
    full_card(ui, mode, |ui| {
        ui.add_space(12.0);
        ui.vertical_centered(|ui| {
            let (rect, _) = ui.allocate_exact_size(Vec2::splat(56.0), Sense::hover());
            if ui.is_rect_visible(rect) {
                let painter = ui.painter();
                let c = rect.center();
                painter.circle_filled(c, 26.0, accent.gamma_multiply(0.14));
                painter.circle_stroke(c, 26.0, Stroke::new(1.5, accent.gamma_multiply(0.65)));
                paint_tab_icon(painter, c, TabIcon::Backups, accent);
            }
            ui.add_space(8.0);
            ui.label(
                RichText::new(title)
                    .font(FontId::proportional(16.0))
                    .strong()
                    .color(accent),
            );
            ui.add_space(4.0);
            ui.label(RichText::new(subtitle).color(p.text_muted));
        });
        ui.add_space(12.0);
    });
}

/// Faixa shimmer neon animada indicando atividade em background.
pub fn paint_shimmer_bar(painter: &egui::Painter, rect: Rect, time_secs: f64, mode: ThemeMode) {
    if !rect.is_positive() {
        return;
    }
    let p = mode.palette();
    let clipped = painter.with_clip_rect(rect);
    clipped.rect_filled(rect, CornerRadius::ZERO, p.bg_well);
    let period = 1.6_f64;
    let t = ((time_secs % period) / period) as f32;
    let seg_w = rect.width() * 0.34;
    let start_x = rect.left() - seg_w + (rect.width() + seg_w * 2.0) * t;
    let bar = Rect::from_min_max(
        Pos2::new(start_x.max(rect.left()), rect.top()),
        Pos2::new((start_x + seg_w).min(rect.right()), rect.bottom()),
    );
    if bar.is_positive() {
        let (c1, c2) = if p.is_light {
            (p.accent_secondary, p.accent_primary)
        } else {
            (VICE_CYAN, VICE_PINK)
        };
        paint_h_gradient(
            &clipped,
            bar,
            &[
                (0.0, c1.gamma_multiply(0.0)),
                (0.3, c1),
                (0.65, c2),
                (1.0, c2.gamma_multiply(0.0)),
            ],
        );
    }
}

/// Dados de um toast na pilha flutuante.
#[derive(Debug, Clone, Copy)]
pub struct ToastItem<'a> {
    pub id: u64,
    pub ok: bool,
    pub text: &'a str,
    pub remaining_frac: f32,
}

/// Pilha de toasts flutuantes (até 3) no canto inferior direito com texto selecionável e
/// pausa automática ao passar o mouse. Retorna `(ids_fechados, algum_em_hover)`.
pub fn paint_toast_stack(
    ctx: &egui::Context,
    toasts: &[ToastItem<'_>],
    mode: ThemeMode,
) -> (Vec<u64>, bool) {
    if toasts.is_empty() {
        return (Vec::new(), false);
    }
    let p = mode.palette();
    let mut closed = Vec::new();
    let mut any_hovered = false;
    egui::Area::new(egui::Id::unique("drivercalango-toast-stack"))
        .order(egui::Order::Foreground)
        .anchor(Align2::RIGHT_BOTTOM, Vec2::new(-18.0, -18.0))
        .show(ctx, |ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 8.0;
                for item in toasts {
                    let accent = if item.ok { p.ok } else { p.error };
                    let card_resp = Frame::new()
                        .fill(p.bg_panel)
                        .stroke(Stroke::new(1.5, accent.gamma_multiply(0.80)))
                        .corner_radius(CornerRadius::same(12))
                        .inner_margin(Margin::symmetric(14, 10))
                        .show(ui, |ui| {
                            ui.push_id(item.id, |ui| {
                                ui.set_max_width(440.0);
                                ui.horizontal_top(|ui| {
                                    let badge = if item.ok { "✓" } else { "!" };
                                    pill(
                                        ui,
                                        badge,
                                        accent,
                                        accent.gamma_multiply(if p.is_light { 0.14 } else { 0.18 }),
                                        accent.gamma_multiply(0.75),
                                    );
                                    ui.vertical(|ui| {
                                        ui.set_max_width(340.0);
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(item.text)
                                                    .strong()
                                                    .color(p.text_main),
                                            )
                                            .wrap()
                                            .selectable(true),
                                        );
                                    });
                                    if ui
                                        .small_button("×")
                                        .on_hover_cursor(CursorIcon::PointingHand)
                                        .clicked()
                                    {
                                        closed.push(item.id);
                                    }
                                });
                                ui.add_space(6.0);
                                let (bar_rect, _) = ui.allocate_exact_size(
                                    Vec2::new(ui.available_width().max(180.0), 3.0),
                                    Sense::hover(),
                                );
                                let painter = ui.painter();
                                painter.rect_filled(bar_rect, CornerRadius::same(2), p.bg_well);
                                let fill_w = bar_rect.width() * item.remaining_frac.clamp(0.0, 1.0);
                                if fill_w > 0.0 {
                                    let fill = Rect::from_min_max(
                                        bar_rect.min,
                                        Pos2::new(bar_rect.left() + fill_w, bar_rect.bottom()),
                                    );
                                    painter.rect_filled(fill, CornerRadius::same(2), accent);
                                }
                            });
                        })
                        .response;
                    if card_resp.hovered() || ui.rect_contains_pointer(card_resp.rect) {
                        any_hovered = true;
                    }
                }
            });
        });
    (closed, any_hovered)
}

/// Banner cinematográfico estilo pôster GTA VI / Leonida no topo da Visão geral, com altura
/// adaptativa para nunca cortar badges nem CTA em telas estreitas ou escala 130%.
pub fn paint_hero_banner(
    ui: &mut Ui,
    mode: ThemeMode,
    headline: &str,
    subtitle: &str,
    badges: &[(&str, Color32)],
    cta: Option<&str>,
) -> bool {
    let vice = mode.is_stylized();
    let mut cta_clicked = false;
    let width = ui.available_width();
    let show_art = vice && width > 560.0;
    let right_margin = if show_art { 200.0 } else { 20.0 };
    let text_w = (width - 40.0 - right_margin).max(160.0);
    let head_h = ui
        .painter()
        .layout(
            headline.to_owned(),
            FontId::proportional(20.5),
            Color32::WHITE,
            text_w,
        )
        .size()
        .y;
    let sub_h = ui
        .painter()
        .layout(
            subtitle.to_owned(),
            FontId::proportional(13.0),
            Color32::WHITE,
            text_w,
        )
        .size()
        .y;
    // Mede largura real dos badges e do CTA para evitar recorte em janelas estreitas ou zoom 130%.
    let gap = ui.spacing().item_spacing.x;
    let mut row_w = 0.0_f32;
    let mut badge_rows = 1usize;
    for (b, _) in badges {
        let badge_w = ui
            .painter()
            .layout_no_wrap((*b).to_owned(), FontId::proportional(11.5), Color32::WHITE)
            .size()
            .x
            + 18.0;
        if row_w > 0.0 && row_w + gap + badge_w > text_w {
            badge_rows += 1;
            row_w = badge_w;
        } else if row_w > 0.0 {
            row_w += gap + badge_w;
        } else {
            row_w = badge_w;
        }
    }
    if let Some(cta_label) = cta {
        let cta_text_w = ui
            .painter()
            .layout_no_wrap(
                cta_label.to_owned(),
                FontId::proportional(13.5),
                Color32::WHITE,
            )
            .size()
            .x;
        let cta_w = (cta_text_w + 28.0).max(110.0) + 6.0;
        if row_w > 0.0 && row_w + gap + cta_w > text_w {
            badge_rows += 1;
        }
    }
    let controls_h = (badge_rows as f32) * 42.0;
    let height = (28.0 + head_h + 6.0 + sub_h + 12.0 + controls_h).max(148.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());

    if ui.is_rect_visible(rect) {
        let painter = ui.painter_at(rect);
        let radius = CornerRadius::same(14);
        if vice {
            painter.rect_filled(rect, radius, Color32::from_rgb(38, 16, 68));
            let inner = rect.shrink(1.0);
            let clipped = ui.painter_at(inner);
            let stops: [(f32, Color32); 4] = match mode {
                ThemeMode::LeonidaMidnight => [
                    (0.0, Color32::from_rgb(9, 14, 30)),
                    (0.45, Color32::from_rgb(16, 28, 62)),
                    (0.78, Color32::from_rgb(44, 24, 78)),
                    (1.0, Color32::from_rgb(14, 22, 46)),
                ],
                ThemeMode::MiamiDaylight => [
                    (0.0, Color32::from_rgb(44, 22, 82)),
                    (0.42, Color32::from_rgb(108, 30, 102)),
                    (0.78, Color32::from_rgb(198, 56, 106)),
                    (1.0, Color32::from_rgb(120, 44, 96)),
                ],
                ThemeMode::ViceSunset | ThemeMode::Classic => [
                    (0.0, Color32::from_rgb(26, 12, 54)),
                    (0.42, Color32::from_rgb(66, 18, 76)),
                    (0.76, Color32::from_rgb(122, 34, 82)),
                    (1.0, Color32::from_rgb(54, 18, 62)),
                ],
            };
            paint_h_gradient(&clipped, inner, &stops);

            // Linhas sutis de horizonte no rodapé do banner.
            let horizon_y = inner.bottom() - 26.0;
            for i in 0..4 {
                let y = horizon_y + (i as f32) * 6.5;
                clipped.line_segment(
                    [Pos2::new(inner.left(), y), Pos2::new(inner.right(), y)],
                    Stroke::new(1.0, VICE_CYAN.gamma_multiply(0.10 + (i as f32) * 0.04)),
                );
            }

            // Sol pôr-do-sol Vice + palmeiras neon na lateral direita (só se houver espaço).
            if show_art {
                let sun_center = Pos2::new(inner.right() - 108.0, inner.top() + 70.0);
                paint_vice_sun(&clipped, sun_center, 44.0);
                paint_palm_silhouette(
                    &clipped,
                    Pos2::new(inner.right() - 156.0, inner.bottom() + 4.0),
                    92.0,
                    20.0,
                    VICE_CYAN.gamma_multiply(0.55),
                );
                paint_palm_silhouette(
                    &clipped,
                    Pos2::new(inner.right() - 157.5, inner.bottom() + 4.0),
                    91.0,
                    20.0,
                    Color32::from_rgb(16, 7, 30),
                );
                paint_palm_silhouette(
                    &clipped,
                    Pos2::new(inner.right() - 48.0, inner.bottom() + 4.0),
                    78.0,
                    -18.0,
                    VICE_PINK.gamma_multiply(0.45),
                );
                paint_palm_silhouette(
                    &clipped,
                    Pos2::new(inner.right() - 46.5, inner.bottom() + 4.0),
                    77.0,
                    -18.0,
                    Color32::from_rgb(16, 7, 30),
                );
            }

            // Faixa neon fina no topo e borda luminosa.
            let stripe = Rect::from_min_max(
                Pos2::new(inner.left(), inner.top()),
                Pos2::new(inner.right(), inner.top() + 3.0),
            );
            paint_sunset_stripe(&clipped, stripe);
            painter.rect_stroke(
                rect,
                radius,
                Stroke::new(1.2, VICE_PINK.gamma_multiply(0.55)),
                StrokeKind::Inside,
            );
        } else {
            painter.rect_filled(rect, radius, Color32::from_gray(32));
            painter.rect_stroke(
                rect,
                radius,
                Stroke::new(1.0, Color32::from_gray(65)),
                StrokeKind::Inside,
            );
        }
    }

    // Conteúdo de texto e CTA sobre o lado esquerdo do banner.
    let content_rect = Rect::from_min_max(
        Pos2::new(rect.left() + 20.0, rect.top() + 14.0),
        Pos2::new(
            (rect.right() - right_margin).max(rect.left() + 120.0),
            rect.bottom() - 10.0,
        ),
    );
    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(content_rect));
    child.set_clip_rect(content_rect);
    child.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 6.0;
        ui.label(
            RichText::new(headline)
                .font(FontId::proportional(20.5))
                .strong()
                .color(Color32::WHITE),
        );
        ui.label(
            RichText::new(subtitle)
                .font(FontId::proportional(13.0))
                .color(if vice {
                    Color32::from_rgb(228, 216, 246)
                } else {
                    Color32::LIGHT_GRAY
                }),
        );
        ui.add_space(2.0);
        ui.horizontal_wrapped(|ui| {
            let pill_scrim = if mode == ThemeMode::MiamiDaylight {
                Color32::from_rgba_unmultiplied(18, 10, 32, 195)
            } else {
                Color32::from_rgba_unmultiplied(14, 8, 26, 150)
            };
            for (text, color) in badges {
                pill(ui, text, *color, pill_scrim, color.gamma_multiply(0.80));
            }
            if let Some(cta_label) = cta {
                ui.add_space(6.0);
                if gradient_button(ui, cta_label, true, mode).clicked() {
                    cta_clicked = true;
                }
            }
        });
    });

    cta_clicked
}

/// Emblema decorativo discreto no rodapé da barra lateral.
pub fn paint_sidebar_footer(
    ui: &mut Ui,
    icon: &egui::TextureHandle,
    version: &str,
    mode: ThemeMode,
    lang: ResolvedLang,
) {
    let p = mode.palette();
    if !mode.is_stylized() {
        ui.label(RichText::new(format!("v{version}")).weak().small());
        return;
    }
    let width = ui.available_width().max(196.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 64.0), Sense::hover());
    if ui.is_rect_visible(rect) {
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, CornerRadius::same(10), p.bg_card);
        painter.rect_stroke(
            rect,
            CornerRadius::same(10),
            Stroke::new(1.0, p.border),
            StrokeKind::Inside,
        );
        let icon_rect = Rect::from_center_size(
            Pos2::new(rect.left() + 28.0, rect.center().y),
            Vec2::new(36.0, 36.0),
        );
        painter.image(
            icon.id(),
            icon_rect,
            Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
            Color32::WHITE,
        );
        let text_clip = Rect::from_min_max(
            Pos2::new(rect.left() + 50.0, rect.top()),
            Pos2::new(rect.right() - 8.0, rect.bottom()),
        );
        let tp = painter.with_clip_rect(text_clip);
        tp.text(
            Pos2::new(rect.left() + 54.0, rect.top() + 22.0),
            Align2::LEFT_CENTER,
            mode.footer_title(),
            FontId::proportional(11.5),
            if p.is_light {
                p.accent_primary
            } else {
                SUNSET_GOLD
            },
        );
        tp.text(
            Pos2::new(rect.left() + 54.0, rect.top() + 40.0),
            Align2::LEFT_CENTER,
            format!("v{version} · {}", tr(lang, "oficial", "official")),
            FontId::proportional(11.0),
            p.text_muted,
        );
    }
}

/// Barra de progresso estilizada Vice Sunset (ciano → rosa → ouro) com contraste garantido.
pub fn progress_bar(ui: &mut Ui, fraction: f32, label: &str, mode: ThemeMode) {
    let frac = fraction.clamp(0.0, 1.0);
    if !mode.is_stylized() {
        ui.add(egui::ProgressBar::new(frac).text(label));
        return;
    }
    let p = mode.palette();
    let width = ui.available_width().max(120.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 22.0), Sense::hover());
    if ui.is_rect_visible(rect) {
        let painter = ui.painter_at(rect);
        let radius = CornerRadius::same(99);
        painter.rect_filled(rect, radius, p.bg_well);
        let fill_w = (rect.width() * frac).max(if frac > 0.0 { 10.0 } else { 0.0 });
        if fill_w > 0.0 {
            let fill_rect = Rect::from_min_max(
                Pos2::new(rect.left() + 1.0, rect.top() + 1.0),
                Pos2::new(
                    (rect.left() + fill_w).min(rect.right() - 1.0),
                    rect.bottom() - 1.0,
                ),
            );
            let clipped = ui.painter_at(fill_rect);
            paint_h_gradient(
                &clipped,
                fill_rect,
                &[(0.0, VICE_CYAN), (0.55, VICE_PINK), (1.0, SUNSET_GOLD)],
            );
        }
        painter.rect_stroke(rect, radius, Stroke::new(1.0, p.border), StrokeKind::Inside);
        let font = FontId::proportional(11.5);
        let galley = painter.layout_no_wrap(label.to_owned(), font.clone(), Color32::WHITE);
        let pill_rect = Rect::from_center_size(
            rect.center(),
            Vec2::new(
                (galley.size().x + 12.0).min(rect.width() - 4.0),
                rect.height() - 4.0,
            ),
        );
        painter.rect_filled(
            pill_rect,
            CornerRadius::same(99),
            Color32::from_rgba_unmultiplied(16, 10, 28, 195),
        );
        painter.text(
            rect.center(),
            Align2::CENTER_CENTER,
            label,
            font,
            Color32::WHITE,
        );
    }
}

/// Título de seção estilizado com pequeno marcador neon à esquerda.
pub fn section_heading(ui: &mut Ui, title: &str, accent: Color32, vice: bool) {
    let text_color = ui.visuals().text_color();
    ui.horizontal(|ui| {
        if vice {
            let (bar, _) = ui.allocate_exact_size(Vec2::new(4.0, 18.0), Sense::hover());
            ui.painter().rect_filled(bar, CornerRadius::same(2), accent);
        }
        ui.label(
            RichText::new(title)
                .font(FontId::proportional(15.5))
                .strong()
                .color(text_color),
        );
    });
}
