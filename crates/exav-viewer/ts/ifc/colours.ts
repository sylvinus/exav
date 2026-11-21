/**
 * The colour of an IFC element the file gives none, by its class. The classes
 * are those of the IFC schemas (IFC2X3, IFC4, IFC4X3). The values are our own,
 * chosen from the class names and the convention BIM viewers share: structure
 * and finishes in neutral greys and stone, roofs in tile red, doors and
 * furniture in wood, glass blue and see-through, services by what they carry
 * (air teal, water blue, power orange).
 */

/** An sRGB colour as `#rrggbb`, and how opaque it is, 0 to 1. */
export interface DefaultColour {
  hex: string;
  alpha: number;
}

const OPAQUE = 1;
const GLASS = 0.35;

const GREY: DefaultColour = { hex: "#bdbdbd", alpha: OPAQUE };

const TABLE: Readonly<Record<string, readonly [hex: string, alpha?: number]>> = {
  // Structure and envelope: neutral.
  IFCWALL: ["#d9d6cf"],
  IFCWALLSTANDARDCASE: ["#d9d6cf"],
  IFCWALLELEMENTEDCASE: ["#d9d6cf"],
  IFCSLAB: ["#c4c4c0"],
  IFCSLABSTANDARDCASE: ["#c4c4c0"],
  IFCSLABELEMENTEDCASE: ["#c4c4c0"],
  IFCFOOTING: ["#a3a09a"],
  IFCPILE: ["#a3a09a"],
  IFCBEAM: ["#b5b2ab"],
  IFCBEAMSTANDARDCASE: ["#b5b2ab"],
  IFCCOLUMN: ["#b5b2ab"],
  IFCCOLUMNSTANDARDCASE: ["#b5b2ab"],
  IFCMEMBER: ["#b5b2ab"],
  IFCMEMBERSTANDARDCASE: ["#b5b2ab"],
  IFCPLATE: ["#c9cdd2"],
  IFCPLATESTANDARDCASE: ["#c9cdd2"],
  IFCBUILDINGELEMENTPART: ["#cfcac0"],
  IFCSTAIR: ["#c9bfae"],
  IFCSTAIRFLIGHT: ["#c9bfae"],
  IFCRAMP: ["#c9bfae"],
  IFCRAMPFLIGHT: ["#c9bfae"],
  IFCRAILING: ["#8b949e"],
  IFCROOF: ["#b5523b"],
  IFCCHIMNEY: ["#b86a55"],
  IFCCOVERING: ["#e6e1d6"],
  IFCBUILDINGELEMENTPROXY: ["#b0b0b0"],
  IFCREINFORCINGBAR: ["#7a6a5c"],
  IFCREINFORCINGMESH: ["#7a6a5c"],
  IFCTENDON: ["#7a6a5c"],
  IFCFASTENER: ["#7d8590"],
  IFCMECHANICALFASTENER: ["#7d8590"],
  IFCDISCRETEACCESSORY: ["#9aa0a6"],
  // Openings: doors in wood, glass blue and see-through.
  IFCDOOR: ["#8a5a3c"],
  IFCDOORSTANDARDCASE: ["#8a5a3c"],
  IFCWINDOW: ["#8ec5e8", GLASS],
  IFCWINDOWSTANDARDCASE: ["#8ec5e8", GLASS],
  IFCCURTAINWALL: ["#8ec5e8", GLASS],
  IFCSKYLIGHT: ["#8ec5e8", GLASS],
  // Rooms and voids: faint.
  IFCSPACE: ["#9ec9e2", 0.25],
  IFCOPENINGELEMENT: ["#e0a030", 0.3],
  // Fittings and furniture.
  IFCFURNISHINGELEMENT: ["#b08d6a"],
  IFCFURNITURE: ["#b08d6a"],
  IFCSYSTEMFURNITUREELEMENT: ["#b08d6a"],
  IFCSANITARYTERMINAL: ["#f0f0f0"],
  IFCLIGHTFIXTURE: ["#f1e38a"],
  // Services, by what they carry.
  IFCDUCTSEGMENT: ["#7fb2a5"],
  IFCDUCTFITTING: ["#7fb2a5"],
  IFCDUCTSILENCER: ["#7fb2a5"],
  IFCPIPESEGMENT: ["#5f8fc4"],
  IFCPIPEFITTING: ["#5f8fc4"],
  IFCCABLECARRIERSEGMENT: ["#d8a24a"],
  IFCCABLECARRIERFITTING: ["#d8a24a"],
  IFCCABLESEGMENT: ["#d8a24a"],
  IFCCABLEFITTING: ["#d8a24a"],
  IFCFLOWSEGMENT: ["#8da2b5"],
  IFCFLOWFITTING: ["#8da2b5"],
  IFCFLOWTERMINAL: ["#8fbfd0"],
  IFCFLOWCONTROLLER: ["#8da2b5"],
  IFCFLOWMOVINGDEVICE: ["#8da2b5"],
  IFCFLOWSTORAGEDEVICE: ["#8da2b5"],
  IFCFLOWTREATMENTDEVICE: ["#8da2b5"],
  IFCENERGYCONVERSIONDEVICE: ["#8da2b5"],
  IFCDISTRIBUTIONELEMENT: ["#8da2b5"],
  IFCDISTRIBUTIONFLOWELEMENT: ["#8da2b5"],
  IFCDISTRIBUTIONCONTROLELEMENT: ["#8da2b5"],
  // Ground and infrastructure.
  IFCSITE: ["#9bb27a"],
  IFCGEOGRAPHICELEMENT: ["#9bb27a"],
  IFCGEOSLICE: ["#9bb27a"],
  IFCGEOMODEL: ["#9bb27a"],
  IFCEARTHWORKSELEMENT: ["#a89878"],
  IFCEARTHWORKSFILL: ["#a89878"],
  IFCEARTHWORKSCUT: ["#a89878"],
  IFCCIVILELEMENT: ["#b0b0b0"],
  IFCPAVEMENT: ["#70757b"],
  IFCROAD: ["#70757b"],
  IFCKERB: ["#a3a09a"],
  IFCRAIL: ["#8c8f94"],
  IFCTRACKELEMENT: ["#8c8f94"],
  IFCBRIDGE: ["#c0bdb6"],
  IFCBRIDGEPART: ["#c0bdb6"],
  IFCTRANSPORTELEMENT: ["#9aa3ab"],
};

const BY_CLASS: ReadonlyMap<string, readonly [hex: string, alpha?: number]> = new Map(Object.entries(TABLE));

/** The colour for a class; a class the table does not list is a neutral grey. */
export function defaultColour(name: string): DefaultColour {
  const key = name.toUpperCase();
  const entry = BY_CLASS.get(key);
  return entry ? { hex: entry[0], alpha: entry[1] ?? OPAQUE } : GREY;
}

/**
 * What a batch is drawn with: sRGB components 0 to 1 and the opacity, the
 * file's colour when it gives one, else its class's.
 */
export function batchLook(given: readonly [number, number, number, number] | null, name: string): { rgb: [number, number, number]; alpha: number } {
  if (given) return { rgb: [given[0], given[1], given[2]], alpha: given[3] };
  const { hex, alpha } = defaultColour(name);
  return { rgb: [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255) as [number, number, number], alpha };
}

/** The colour of a category in the layer list: a swatch, `#rrggbb`. */
export function categoryColor(name: string): string {
  return defaultColour(name).hex;
}
