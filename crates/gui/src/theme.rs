//! Tema visual estilo GTA VI (Vice Sunset / Leonida) e componentes desenhados com `egui::Painter`.
//!
//! Sem dependências externas nem imagens embutidas: gradientes, sol retrô fatiado, silhuetas de
//! palmeiras e botões com brilho neon são desenhados diretamente em vetores/malhas na GPU (wgpu),
//! mantendo nitidez em qualquer DPI e fallback limpo por software.

use eframe::egui::{
    self, Align2, Color32, CornerRadius, FontId, Frame, Margin, Pos2, Rect, Response, RichText,
    Sense, Shape, Stroke, StrokeKind, TextStyle, Ui, Vec2, epaint,
};
use serde::{Deserialize, Serialize};

/// Tema selecionado pelo usuário nas configurações da GUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    /// Paleta crepúsculo de Vice City / Leonida (magenta, coral, ouro e ciano elétrico).
    #[default]
    ViceSunset,
    /// Visual escuro padrão mais neutro.
    Classic,
}

impl ThemeMode {
    pub const fn label(self) -> &'static str {
        match self {
            Self::ViceSunset => "Vice Sunset (GTA VI)",
            Self::Classic => "Clássico escuro",
        }
    }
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
pub const TEXT_DIM: Color32 = Color32::from_rgb(122, 105, 158);

/// Aplica o tema escolhido ao contexto do `egui`.
pub fn apply(ctx: &egui::Context, mode: ThemeMode) {
    let mut style = egui::Style::default();
    style.spacing.item_spacing = Vec2::new(10.0, 8.0);
    style.spacing.button_padding = Vec2::new(14.0, 7.0);
    style.spacing.window_margin = Margin::same(16);
    style.spacing.combo_height = 240.0;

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

    let mut visuals = egui::Visuals::dark();
    if mode == ThemeMode::ViceSunset {
        visuals.panel_fill = BG_DEEP;
        visuals.window_fill = BG_PANEL;
        visuals.extreme_bg_color = BG_WELL;
        visuals.faint_bg_color = Color32::from_rgb(23, 14, 42);
        visuals.code_bg_color = BG_WELL;
        visuals.override_text_color = Some(TEXT_MAIN);
        visuals.hyperlink_color = VICE_CYAN;
        visuals.warn_fg_color = SUNSET_GOLD;
        visuals.error_fg_color = HEAT_RED;
        visuals.window_corner_radius = CornerRadius::same(14);
        visuals.window_stroke = Stroke::new(1.5, VICE_PINK.gamma_multiply(0.65));
        visuals.menu_corner_radius = CornerRadius::same(10);

        visuals.selection.bg_fill = VICE_PINK.gamma_multiply(0.32);
        visuals.selection.stroke = Stroke::new(1.5, VICE_CYAN);

        visuals.widgets.noninteractive.bg_fill = BG_PANEL;
        visuals.widgets.noninteractive.weak_bg_fill = BG_CARD;
        visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER_SUBTLE);
        visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT_MAIN);
        visuals.widgets.noninteractive.corner_radius = CornerRadius::same(8);

        visuals.widgets.inactive.bg_fill = BG_CARD;
        visuals.widgets.inactive.weak_bg_fill = BG_CARD;
        visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER_SUBTLE);
        visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT_MAIN);
        visuals.widgets.inactive.corner_radius = CornerRadius::same(8);

        visuals.widgets.hovered.bg_fill = BG_CARD_ALT;
        visuals.widgets.hovered.weak_bg_fill = BG_CARD_ALT;
        visuals.widgets.hovered.bg_stroke = Stroke::new(1.25, VICE_CYAN);
        visuals.widgets.hovered.fg_stroke = Stroke::new(1.5, Color32::WHITE);
        visuals.widgets.hovered.corner_radius = CornerRadius::same(8);

        visuals.widgets.active.bg_fill = Color32::from_rgb(66, 24, 86);
        visuals.widgets.active.weak_bg_fill = Color32::from_rgb(66, 24, 86);
        visuals.widgets.active.bg_stroke = Stroke::new(1.5, VICE_PINK);
        visuals.widgets.active.fg_stroke = Stroke::new(1.5, Color32::WHITE);
        visuals.widgets.active.corner_radius = CornerRadius::same(8);

        visuals.widgets.open.bg_fill = BG_CARD_ALT;
        visuals.widgets.open.weak_bg_fill = BG_CARD_ALT;
        visuals.widgets.open.bg_stroke = Stroke::new(1.2, LEONIDA_VIOLET);
        visuals.widgets.open.fg_stroke = Stroke::new(1.0, Color32::WHITE);
        visuals.widgets.open.corner_radius = CornerRadius::same(8);
    }

    style.visuals = visuals;
    ctx.set_theme(egui::Theme::Dark);
    ctx.set_style_of(egui::Theme::Dark, style);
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
pub fn brand_logo(ui: &mut Ui, icon: &egui::TextureHandle, vice: bool) {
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
                        .color(if vice { TEXT_MAIN } else { Color32::WHITE }),
                );
                ui.label(
                    RichText::new("CALANGO")
                        .font(FontId::proportional(19.0))
                        .strong()
                        .color(if vice { VICE_PINK } else { Color32::LIGHT_BLUE }),
                );
                if vice {
                    pill(
                        ui,
                        "VICE",
                        SUNSET_GOLD,
                        Color32::from_rgba_unmultiplied(255, 59, 154, 42),
                        VICE_PINK.gamma_multiply(0.8),
                    );
                }
            });
            ui.label(
                RichText::new("LEONIDA EDITION · DRIVERS, FIRMWARE & APPS")
                    .font(FontId::proportional(9.5))
                    .color(if vice { VICE_CYAN } else { Color32::GRAY }),
            );
        });
    });
}

// --- Componentes reutilizáveis ---------------------------------------------------------------

pub fn card_frame(vice: bool) -> Frame {
    if vice {
        Frame::new()
            .fill(BG_CARD)
            .stroke(Stroke::new(1.0, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::same(14))
    } else {
        Frame::group(&egui::Style::default())
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::same(12))
    }
}

pub fn terminal_frame(vice: bool) -> Frame {
    Frame::new()
        .fill(if vice {
            BG_WELL
        } else {
            Color32::from_rgb(18, 18, 22)
        })
        .stroke(Stroke::new(
            1.0,
            if vice {
                VICE_CYAN.gamma_multiply(0.35)
            } else {
                Color32::from_gray(60)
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
pub fn gradient_button(ui: &mut Ui, label: &str, enabled: bool, vice: bool) -> Response {
    if !vice {
        return ui.add_enabled(enabled, egui::Button::new(RichText::new(label).strong()));
    }
    let font = FontId::proportional(13.5);
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font, Color32::WHITE);
    let desired = Vec2::new(
        (galley.size().x + 28.0).max(110.0),
        (galley.size().y + 16.0).max(34.0),
    );
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(desired, sense);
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
        } else {
            painter.rect_filled(rect, radius, Color32::from_rgb(35, 24, 56));
            painter.rect_stroke(
                rect,
                radius,
                Stroke::new(1.0, BORDER_SUBTLE),
                StrokeKind::Inside,
            );
            painter.text(
                rect.center(),
                Align2::CENTER_CENTER,
                label,
                FontId::proportional(13.5),
                TEXT_DIM,
            );
        }
    }
    response
}

/// Botão secundário com contorno ciano neon.
pub fn cyan_button(ui: &mut Ui, label: &str, vice: bool) -> Response {
    if !vice {
        return ui.button(label);
    }
    let font = FontId::proportional(13.0);
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font.clone(), VICE_CYAN);
    let desired = Vec2::new(
        (galley.size().x + 24.0).max(88.0),
        (galley.size().y + 14.0).max(32.0),
    );
    let (rect, response) = ui.allocate_exact_size(desired, Sense::click());
    if ui.is_rect_visible(rect) {
        let hovered = response.hovered();
        let fill = if response.is_pointer_button_down_on() {
            VICE_CYAN.gamma_multiply(0.24)
        } else if hovered {
            VICE_CYAN.gamma_multiply(0.14)
        } else {
            BG_CARD
        };
        let stroke = Stroke::new(
            if hovered { 1.4 } else { 1.0 },
            if hovered {
                VICE_CYAN
            } else {
                VICE_CYAN.gamma_multiply(0.55)
            },
        );
        let painter = ui.painter();
        painter.rect_filled(rect, CornerRadius::same(8), fill);
        painter.rect_stroke(rect, CornerRadius::same(8), stroke, StrokeKind::Inside);
        painter.text(
            rect.center(),
            Align2::CENTER_CENTER,
            label,
            font,
            if hovered { Color32::WHITE } else { VICE_CYAN },
        );
    }
    response
}

/// Botão de ação destrutiva (ex.: apagar backups antigos) com contorno vermelho-neon.
pub fn danger_button(ui: &mut Ui, label: &str, enabled: bool, vice: bool) -> Response {
    if !vice {
        return ui.add_enabled(
            enabled,
            egui::Button::new(RichText::new(label).color(HEAT_RED)),
        );
    }
    let font = FontId::proportional(13.0);
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font.clone(), HEAT_RED);
    let desired = Vec2::new(
        (galley.size().x + 24.0).max(96.0),
        (galley.size().y + 14.0).max(32.0),
    );
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(desired, sense);
    if ui.is_rect_visible(rect) {
        let hovered = enabled && response.hovered();
        let fill = if !enabled {
            Color32::from_rgb(35, 24, 56)
        } else if response.is_pointer_button_down_on() {
            HEAT_RED.gamma_multiply(0.28)
        } else if hovered {
            HEAT_RED.gamma_multiply(0.18)
        } else {
            BG_CARD
        };
        let stroke = if !enabled {
            Stroke::new(1.0, BORDER_SUBTLE)
        } else {
            Stroke::new(
                if hovered { 1.4 } else { 1.0 },
                if hovered {
                    HEAT_RED
                } else {
                    HEAT_RED.gamma_multiply(0.65)
                },
            )
        };
        let fg = if !enabled {
            TEXT_DIM
        } else if hovered {
            Color32::WHITE
        } else {
            HEAT_RED
        };
        let painter = ui.painter();
        painter.rect_filled(rect, CornerRadius::same(8), fill);
        painter.rect_stroke(rect, CornerRadius::same(8), stroke, StrokeKind::Inside);
        painter.text(rect.center(), Align2::CENTER_CENTER, label, font, fg);
    }
    response
}

/// Botão de aba na barra lateral, com faixa neon vertical ativa e badge numérico opcional.
pub fn sidebar_tab(
    ui: &mut Ui,
    selected: bool,
    label: &str,
    badge: Option<(&str, Color32)>,
    vice: bool,
) -> Response {
    if !vice {
        let text = match badge {
            Some((b, _)) => format!("{label} ({b})"),
            None => label.to_owned(),
        };
        return ui.selectable_label(selected, text);
    }
    let desired = Vec2::new(ui.available_width(), 38.0);
    let (rect, response) = ui.allocate_exact_size(desired, Sense::click());
    if ui.is_rect_visible(rect) {
        let hovered = response.hovered();
        let painter = ui.painter();
        let radius = CornerRadius::same(9);
        if selected {
            painter.rect_filled(rect, radius, BG_CARD_ALT);
            painter.rect_stroke(
                rect,
                radius,
                Stroke::new(1.1, VICE_PINK.gamma_multiply(0.65)),
                StrokeKind::Inside,
            );
            let accent = Rect::from_min_max(
                Pos2::new(rect.left() + 3.0, rect.top() + 6.0),
                Pos2::new(rect.left() + 7.0, rect.bottom() - 6.0),
            );
            paint_v_gradient(
                painter,
                accent,
                &[(0.0, SUNSET_GOLD), (0.5, SUNSET_CORAL), (1.0, VICE_PINK)],
            );
        } else if hovered {
            painter.rect_filled(rect, radius, BG_CARD);
            painter.rect_stroke(
                rect,
                radius,
                Stroke::new(1.0, VICE_CYAN.gamma_multiply(0.35)),
                StrokeKind::Inside,
            );
        }

        let text_color = if selected {
            Color32::WHITE
        } else if hovered {
            TEXT_MAIN
        } else {
            TEXT_MUTED
        };
        painter.text(
            Pos2::new(rect.left() + 16.0, rect.center().y),
            Align2::LEFT_CENTER,
            label,
            FontId::proportional(if selected { 14.0 } else { 13.5 }),
            text_color,
        );

        if let Some((badge_text, color)) = badge {
            let galley = painter.layout_no_wrap(
                badge_text.to_owned(),
                FontId::proportional(11.0),
                Color32::WHITE,
            );
            let pill_w = (galley.size().x + 12.0).max(22.0);
            let pill_rect = Rect::from_min_max(
                Pos2::new(rect.right() - pill_w - 8.0, rect.center().y - 9.0),
                Pos2::new(rect.right() - 8.0, rect.center().y + 9.0),
            );
            painter.rect_filled(pill_rect, CornerRadius::same(9), color.gamma_multiply(0.24));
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
    }
    response
}

/// Cartão de métrica (KPI) no painel de Visão geral.
pub fn kpi_card(
    ui: &mut Ui,
    accent: Color32,
    title: &str,
    value: &str,
    subtitle: &str,
    vice: bool,
) {
    let frame = card_frame(vice).inner_margin(Margin::same(14));
    let response = frame.show(ui, |ui| {
        ui.set_min_width(165.0);
        ui.set_min_height(82.0);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 4.0;
            ui.label(
                RichText::new(title.to_uppercase())
                    .font(FontId::proportional(10.5))
                    .strong()
                    .color(if vice { TEXT_MUTED } else { Color32::GRAY }),
            );
            ui.label(
                RichText::new(value)
                    .font(FontId::proportional(26.0))
                    .strong()
                    .color(if vice { accent } else { Color32::WHITE }),
            );
            ui.label(
                RichText::new(subtitle)
                    .font(FontId::proportional(11.5))
                    .color(if vice { TEXT_DIM } else { Color32::GRAY }),
            );
        });
    });
    if vice {
        let rect = response.response.rect;
        let top_bar = Rect::from_min_max(
            Pos2::new(rect.left() + 12.0, rect.top() + 1.0),
            Pos2::new(rect.right() - 12.0, rect.top() + 3.5),
        );
        ui.painter()
            .rect_filled(top_bar, CornerRadius::same(2), accent);
    }
}

/// Banner cinematográfico estilo pôster GTA VI / Leonida no topo da Visão geral.
pub fn paint_hero_banner(
    ui: &mut Ui,
    vice: bool,
    headline: &str,
    subtitle: &str,
    badges: &[(&str, Color32)],
    cta: Option<&str>,
) -> bool {
    let mut cta_clicked = false;
    let width = ui.available_width();
    let height = 136.0;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());

    if ui.is_rect_visible(rect) {
        let painter = ui.painter_at(rect);
        let radius = CornerRadius::same(14);
        if vice {
            painter.rect_filled(rect, radius, Color32::from_rgb(38, 16, 68));
            let inner = rect.shrink(1.0);
            let clipped = ui.painter_at(inner);
            paint_h_gradient(
                &clipped,
                inner,
                &[
                    (0.0, Color32::from_rgb(26, 12, 54)),
                    (0.42, Color32::from_rgb(66, 18, 76)),
                    (0.76, Color32::from_rgb(122, 34, 82)),
                    (1.0, Color32::from_rgb(54, 18, 62)),
                ],
            );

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
            if width > 460.0 {
                let sun_center = Pos2::new(inner.right() - 108.0, inner.top() + 66.0);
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
        Pos2::new(rect.left() + 20.0, rect.top() + 16.0),
        Pos2::new(
            (rect.right() - 200.0).max(rect.left() + 260.0),
            rect.bottom() - 12.0,
        ),
    );
    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(content_rect));
    child.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 6.0;
        ui.label(
            RichText::new(headline)
                .font(FontId::proportional(21.0))
                .strong()
                .color(Color32::WHITE),
        );
        ui.label(
            RichText::new(subtitle)
                .font(FontId::proportional(13.0))
                .color(if vice {
                    TEXT_MUTED
                } else {
                    Color32::LIGHT_GRAY
                }),
        );
        ui.add_space(2.0);
        ui.horizontal_wrapped(|ui| {
            for (text, color) in badges {
                pill(
                    ui,
                    text,
                    *color,
                    color.gamma_multiply(0.18),
                    color.gamma_multiply(0.65),
                );
            }
            if let Some(cta_label) = cta {
                ui.add_space(6.0);
                if gradient_button(ui, cta_label, true, vice).clicked() {
                    cta_clicked = true;
                }
            }
        });
    });

    cta_clicked
}

/// Emblema decorativo discreto no rodapé da barra lateral.
pub fn paint_sidebar_footer(ui: &mut Ui, icon: &egui::TextureHandle, version: &str, vice: bool) {
    if !vice {
        ui.label(RichText::new(format!("v{version}")).weak().small());
        return;
    }
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 64.0), Sense::hover());
    if ui.is_rect_visible(rect) {
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, CornerRadius::same(10), BG_CARD);
        painter.rect_stroke(
            rect,
            CornerRadius::same(10),
            Stroke::new(1.0, BORDER_SUBTLE),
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
        painter.text(
            Pos2::new(rect.left() + 54.0, rect.top() + 22.0),
            Align2::LEFT_CENTER,
            "VICE SUNSET",
            FontId::proportional(11.5),
            SUNSET_GOLD,
        );
        painter.text(
            Pos2::new(rect.left() + 54.0, rect.top() + 40.0),
            Align2::LEFT_CENTER,
            format!("v{version} · oficial"),
            FontId::proportional(11.0),
            TEXT_MUTED,
        );
    }
}

/// Barra de progresso estilizada Vice Sunset (ciano → rosa → ouro).
pub fn progress_bar(ui: &mut Ui, fraction: f32, label: &str, vice: bool) {
    let frac = fraction.clamp(0.0, 1.0);
    if !vice {
        ui.add(egui::ProgressBar::new(frac).text(label));
        return;
    }
    let width = ui.available_width().max(120.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 20.0), Sense::hover());
    if ui.is_rect_visible(rect) {
        let painter = ui.painter_at(rect);
        let radius = CornerRadius::same(99);
        painter.rect_filled(rect, radius, BG_WELL);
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
        painter.rect_stroke(
            rect,
            radius,
            Stroke::new(1.0, BORDER_SUBTLE),
            StrokeKind::Inside,
        );
        painter.text(
            rect.center(),
            Align2::CENTER_CENTER,
            label,
            FontId::proportional(11.5),
            Color32::WHITE,
        );
    }
}

/// Título de seção estilizado com pequeno marcador neon à esquerda.
pub fn section_heading(ui: &mut Ui, title: &str, accent: Color32, vice: bool) {
    ui.horizontal(|ui| {
        if vice {
            let (bar, _) = ui.allocate_exact_size(Vec2::new(4.0, 18.0), Sense::hover());
            ui.painter().rect_filled(bar, CornerRadius::same(2), accent);
        }
        ui.label(
            RichText::new(title)
                .font(FontId::proportional(15.5))
                .strong()
                .color(if vice { TEXT_MAIN } else { Color32::WHITE }),
        );
    });
}
